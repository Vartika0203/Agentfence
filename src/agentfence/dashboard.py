from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html
import json
import os
import secrets
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import yaml
from mcp import types
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from .audit import AuditLog
from .config import ArgumentCondition, PolicyFile, PolicyRule, load_policy
from .gateway import GatewayService, RuntimeSlot

COOKIE_NAME = "agentfence_session"
SESSION_SECONDS = 8 * 60 * 60
CONDITION_ROWS = 4
CONDITION_OPERATORS = (
    ("equals", "equals"),
    ("not_equals", "does not equal"),
    ("contains", "contains"),
    ("starts_with", "starts with"),
    ("ends_with", "ends with"),
    ("path_under", "path is under folder"),
    ("exists", "is present"),
    ("missing", "is missing"),
)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class Dashboard:
    def __init__(
        self,
        *,
        audit: AuditLog,
        runtime_slot: RuntimeSlot,
        gateway_service: GatewayService | None,
        policy_path: Path,
        operator_password: str,
        session_secret: str,
    ):
        self.audit = audit
        self.runtime_slot = runtime_slot
        self.gateway_service = gateway_service
        self.policy_path = policy_path
        self.operator_password = operator_password
        self.session_secret = session_secret.encode("utf-8")
        self.login_failures: dict[str, list[float]] = {}
        self.demo_runs: list[dict[str, str]] = []

    def _session(self, csrf: str, expires: int) -> str:
        payload = _b64(json.dumps({"csrf": csrf, "exp": expires}, separators=(",", ":")).encode())
        signature = _b64(hmac.new(self.session_secret, payload.encode(), hashlib.sha256).digest())
        return f"{payload}.{signature}"

    def _read_session(self, request: Request) -> dict | None:
        value = request.cookies.get(COOKIE_NAME, "")
        try:
            payload, signature = value.split(".", 1)
            expected = _b64(hmac.new(self.session_secret, payload.encode(), hashlib.sha256).digest())
            if not hmac.compare_digest(signature, expected):
                return None
            padded = payload + "=" * (-len(payload) % 4)
            session = json.loads(base64.urlsafe_b64decode(padded.encode()))
            if not isinstance(session, dict) or int(session.get("exp", 0)) <= int(time.time()):
                return None
            return session
        except (ValueError, TypeError, binascii.Error):
            return None

    @staticmethod
    def _same_origin(request: Request) -> bool:
        origin = request.headers.get("origin")
        expected_scheme = request.url.scheme.lower()
        expected_netloc = request.url.netloc.lower()

        def matches(value: str, *, origin_only: bool) -> bool:
            try:
                parsed = urlsplit(value)
                if (
                    parsed.scheme.lower() != expected_scheme
                    or parsed.netloc.lower() != expected_netloc
                    or parsed.username is not None
                    or parsed.password is not None
                ):
                    return False
                return not origin_only or (
                    parsed.path in {"", "/"} and not parsed.query and not parsed.fragment
                )
            except ValueError:
                return False

        if origin and origin.lower() != "null":
            return matches(origin, origin_only=True)
        referer = request.headers.get("referer")
        if referer:
            return matches(referer, origin_only=False)
        return (
            request.headers.get("sec-fetch-site", "").lower() == "same-origin"
            and request.headers.get("sec-fetch-mode", "").lower() == "navigate"
            and request.headers.get("sec-fetch-dest", "").lower() == "document"
        )

    @staticmethod
    def _response(body: str, status_code: int = 200) -> HTMLResponse:
        response = HTMLResponse(body, status_code=status_code)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    @staticmethod
    def _styles() -> str:
        stylesheet = Path(__file__).with_name("dashboard.css")
        css = stylesheet.read_text(encoding="utf-8")
        for name in ("tokens.css", "base.css"):
            import_rule = f'@import url("./{name}");'
            css = css.replace(
                import_rule,
                Path(__file__).with_name(name).read_text(encoding="utf-8"),
            )
        return css

    @staticmethod
    def _page(
        title: str,
        content: str,
        *,
        authenticated: bool = False,
        csrf: str = "",
    ) -> str:
        if authenticated:
            nav = (
                "<nav class='topnav desktop-nav' aria-label='Console sections'>"
                "<a href='#rules'>Rules</a><a href='#live-demo'>Live demo</a>"
                "<a href='#schemas'>Schemas</a><a href='#audit'>Audit</a></nav>"
                "<details class='mobile-nav'><summary>Sections</summary>"
                "<nav class='mobile-nav-links' aria-label='Console sections'>"
                "<a href='#rules'>Rules</a><a href='#live-demo'>Live demo</a>"
                "<a href='#schemas'>Schemas</a><a href='#audit'>Audit</a></nav></details>"
                "<form id='logout-form' class='signout-form' method='post' action='/logout'>"
                "<input type='hidden' name='csrf' value='"
                + html.escape(csrf, quote=True)
                + "'><button class='button button-quiet' type='submit'>Sign out</button></form>"
            )
        else:
            nav = "<span class='workspace-label'>Operator access</span>"
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>{html.escape(title)} | AgentFence</title>"
            "<meta name='description' content='Manage MCP firewall rules, inspect tool schema changes, and follow the local audit trail.'>"
            "<style>"
            + Dashboard._styles()
            + "</style></head><body><header class='topbar'>"
            "<a class='brand' href='/' aria-label='AgentFence home'>AGENTFENCE</a>"
            + nav
            + "</header>"
            + content
            + "</body></html>"
        )

    async def login_page(self, request: Request) -> Response:
        body = self._page(
            "Operator sign in",
            "<main class='login-shell'><section class='login-card' aria-labelledby='login-heading'>"
            "<h1 id='login-heading'>Operator sign in</h1>"
            "<p class='muted'>Sign in to manage firewall rules and inspect the audit trail.</p>"
            "<form class='login-form' method='post' action='/login'><label for='operator-password'>Operator password</label>"
            "<input id='operator-password' name='password' type='password' autocomplete='current-password' required>"
            "<button class='button button-primary' type='submit'>Sign in</button></form></section></main>",
        )
        return self._response(body)

    async def login(self, request: Request) -> Response:
        if not self._same_origin(request):
            return self._response("Request origin rejected.", 403)
        peer = request.client.host if request.client else "unknown"
        now = time.time()
        failures = [stamp for stamp in self.login_failures.get(peer, []) if now - stamp < 60]
        self.login_failures[peer] = failures
        if len(failures) >= 5:
            return self._response("Too many login attempts. Wait one minute and try again.", 429)
        form = await self._form(request)
        submitted = str(form.get("password", ""))[:1024]
        if not hmac.compare_digest(submitted, self.operator_password):
            failures.append(now)
            self.login_failures[peer] = failures
            return self._response(
                self._page(
                    "Operator sign in",
                    "<main class='login-shell'><section class='login-card'><p>Incorrect password.</p>"
                    "<a href='/login'>Try again</a></section></main>",
                ),
                401,
            )
        self.login_failures.pop(peer, None)
        csrf = secrets.token_urlsafe(32)
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(
            COOKIE_NAME,
            self._session(csrf, int(time.time()) + SESSION_SECONDS),
            max_age=SESSION_SECONDS,
            httponly=True,
            samesite="strict",
            secure=False,
            path="/",
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @staticmethod
    def _condition_label(condition: ArgumentCondition) -> str:
        labels = dict(CONDITION_OPERATORS)
        if condition.operator in {"exists", "missing"}:
            return f"{condition.path} {labels[condition.operator]}"
        value = condition.value
        if condition.operator in {"equals", "not_equals"}:
            rendered = json.dumps(value, ensure_ascii=False)
        else:
            rendered = str(value)
        return f"{condition.path} {labels[condition.operator]} {rendered}"

    def _rule_form(
        self,
        csrf: str,
        catalog: list[tuple[str, str]],
        rule: PolicyRule | None,
    ) -> str:
        rule_id = rule.id if rule else ""
        name = rule.name if rule else ""
        action = rule.action if rule else "allow"
        schema = json.dumps(rule.arguments_schema, indent=2, ensure_ascii=False) if rule and rule.arguments_schema else ""
        selected_tool = f"{rule.upstream}::{rule.tool}" if rule else ""
        tools = []
        for upstream, tool in catalog:
            key = f"{upstream}::{tool}"
            selected = " selected" if key == selected_tool else ""
            tools.append(
                f"<option value='{html.escape(key, quote=True)}'{selected}>"
                f"{html.escape(upstream)} / {html.escape(tool)}</option>"
            )
        condition_rows = []
        current_conditions = list(rule.conditions) if rule else []
        operator_labels = "".join(
            f"<option value='{operator}'>{html.escape(label)}</option>"
            for operator, label in CONDITION_OPERATORS
        )
        for index in range(CONDITION_ROWS):
            condition = current_conditions[index] if index < len(current_conditions) else None
            path_value = condition.path if condition else ""
            operator_value = condition.operator if condition else ""
            if condition and condition.operator in {"equals", "not_equals"}:
                value = json.dumps(condition.value, ensure_ascii=False)
            else:
                value = str(condition.value) if condition and condition.value is not None else ""
            selected_options = operator_labels
            if operator_value:
                selected_options = selected_options.replace(
                    f"value='{operator_value}'", f"value='{operator_value}' selected", 1
                )
            condition_rows.append(
                "<div class='condition-row'><label>Argument path "
                + str(index + 1)
                + "<input name='condition_path_"
                + str(index + 1)
                + "' value='"
                + html.escape(path_value, quote=True)
                + "' placeholder='file.path'></label><label>Operator<select name='condition_operator_"
                + str(index + 1)
                + "'><option value=''>No condition</option>"
                + selected_options
                + "</select></label><label>Value<input name='condition_value_"
                + str(index + 1)
                + "' value='"
                + html.escape(value, quote=True)
                + "' placeholder='JSON scalar or folder path'></label></div>"
            )
        title = "Edit rule" if rule else "Add a firewall rule"
        submit = "Save rule" if rule else "Add rule"
        schema_note = "Optional JSON Schema for additional argument constraints."
        if not catalog:
            schema_note = "Connect an upstream with published tools before adding rules."
        return (
            "<section class='rule-editor' id='rule-editor' aria-labelledby='rule-form-heading'>"
            f"<h3 id='rule-form-heading'>{title}</h3><p class='muted'>A rule matches the exact upstream and tool. "
            "Every argument condition below must match. Block rules take precedence over allow rules.</p>"
            "<form class='rule-form' method='post' action='/rules/save'><input type='hidden' name='csrf' value='"
            + html.escape(csrf, quote=True)
            + "'><input type='hidden' name='rule_id' value='"
            + html.escape(rule_id, quote=True)
            + "'><div class='rule-form-grid'><label>Rule name<input name='name' maxlength='80' required value='"
            + html.escape(name, quote=True)
            + "' placeholder='Allow reports folder reads'></label><label>Tool<select name='tool_key' required>"
            + "<option value=''>Choose a published tool</option>"
            + "".join(tools)
            + "</select></label><label>Action<select name='action' required>"
            + f"<option value='allow'{ ' selected' if action == 'allow' else ''}>Allow</option>"
            + f"<option value='block'{ ' selected' if action == 'block' else ''}>Block</option>"
            + "</select></label></div><fieldset class='conditions-fieldset'><legend>Argument conditions</legend>"
            "<p class='field-hint'>Leave a row blank to skip it. Paths use dot notation; all filled rows must match. "
            "For equals values, enter a JSON scalar such as <code>&quot;report.txt&quot;</code> or <code>true</code>. "
            "Path-under values must be absolute directory paths.</p>"
            + "".join(condition_rows)
            + "</fieldset><details class='advanced-rule'><summary>Advanced argument schema</summary>"
            "<label>JSON Schema<textarea name='arguments_schema' rows='7' spellcheck='false' placeholder='{&quot;type&quot;: &quot;object&quot;, &quot;properties&quot;: {}}'>"
            + html.escape(schema)
            + "</textarea></label><p class='field-hint'>"
            + html.escape(schema_note)
            + "</p></details><div class='form-actions'><button class='button button-primary' type='submit'"
            + (" disabled" if not catalog else "")
            + f">{submit}</button>"
            + ("<a class='button button-quiet' href='/#rules'>Cancel edit</a>" if rule else "")
            + "</div></form></section>"
        )

    async def home(self, request: Request) -> Response:
        session = self._read_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        csrf = html.escape(str(session.get("csrf", "")), quote=True)
        try:
            policy = load_policy(self.policy_path)
        except Exception:
            policy = None
        runtime = self.runtime_slot.current
        catalog: list[tuple[str, str]] = []
        catalog_error = False
        if runtime is not None:
            for upstream in runtime.config.upstreams:
                try:
                    catalog.extend(
                        (upstream.id, tool.name)
                        for tool in await runtime.list_upstream_tools(upstream.id)
                    )
                except Exception:
                    catalog_error = True
        edit_id = request.query_params.get("edit", "")
        editing_rule = policy.rule_by_id(edit_id) if policy is not None and edit_id else None
        if edit_id and editing_rule is None:
            edit_notice = "<div class='notice'>That rule was not found. Choose a current rule to edit.</div>"
        else:
            edit_notice = ""

        published_count = 0
        if policy is not None:
            published_count = sum(
                1 for upstream, tool in catalog if policy.can_allow_tool(upstream, tool)
            )
        sections: list[str] = ["<main class='workspace'>"]
        sections.append(
            "<section class='overview section' aria-labelledby='overview-heading'><div class='section-head'>"
            "<div><h1 id='overview-heading'>AgentFence rule engine</h1>"
            "<p class='lead'>Every MCP tool call is evaluated against your rules before it reaches the upstream. "
            "A matching block wins; unmatched calls are blocked.</p></div></div>"
            "<div class='flow' aria-label='Agent request, rule evaluation, security filters, MCP tool'>"
            "<span>Agent request</span><b aria-hidden='true'>→</b><span>Rules</span><b aria-hidden='true'>→</b>"
            "<span>Safety filters</span><b aria-hidden='true'>→</b><span>MCP tool</span></div>"
            "<dl class='metrics'><div><dt>Gateway</dt><dd><span class='pill allow'>Online</span></dd></div>"
            f"<div><dt>Connected upstreams</dt><dd class='figure measured'>{len(runtime.config.upstreams) if runtime else 0}</dd></div>"
            f"<div><dt>Tools with allow rules</dt><dd class='figure measured'>{published_count}</dd></div>"
            f"<div><dt>Active rules</dt><dd class='figure measured'>{len(policy.rules) if policy else 0}</dd></div>"
            "</dl></section>"
        )

        sections.append(
            "<section class='section' id='rules' aria-labelledby='rules-heading'><div class='section-head'>"
            "<div><h2 id='rules-heading'>Firewall rules</h2><p class='muted'>"
            "Rules match an exact upstream and tool. Conditions inspect call arguments. "
            "All conditions on a rule must match; any matching block overrides matching allows.</p></div>"
            "<span class='pill deny'>Unmatched: block</span></div>"
        )
        sections.append(edit_notice)
        if policy is None:
            sections.append(
                "<div class='empty'>Rules are unavailable because the policy file could not be loaded. "
                "Tool calls fail closed until the policy is repaired.</div>"
            )
        elif policy.rules:
            sections.append(
                "<div class='table-scroll'><table class='rules-table'><thead><tr>"
                "<th>Rule</th><th>Match</th><th>Action</th><th>Manage</th></tr></thead><tbody>"
            )
            for rule in policy.rules:
                if rule.conditions:
                    match_text = " AND ".join(self._condition_label(item) for item in rule.conditions)
                else:
                    match_text = "All arguments"
                if rule.arguments_schema:
                    match_text += " · JSON Schema guard"
                action_class = "allow" if rule.action == "allow" else "deny"
                sections.append(
                    "<tr><td data-label='Rule'><strong>"
                    + html.escape(rule.name)
                    + "</strong><div class='rule-id measured'>"
                    + html.escape(rule.id)
                    + "</div></td><td data-label='Match'><code>"
                    + html.escape(rule.upstream + " / " + rule.tool)
                    + "</code><div class='rule-match measured'>"
                    + html.escape(match_text)
                    + "</div></td><td data-label='Action'><span class='pill "
                    + action_class
                    + "'>"
                    + rule.action.capitalize()
                    + "</span></td><td data-label='Manage'><div class='rule-actions'>"
                    "<a class='button button-quiet' href='/?edit="
                    + quote(rule.id, safe="")
                    + "#rule-editor'>Edit</a><form method='post' action='/rules/delete'>"
                    "<input type='hidden' name='csrf' value='"
                    + csrf
                    + "'><input type='hidden' name='rule_id' value='"
                    + html.escape(rule.id, quote=True)
                    + "'><button class='button button-danger' type='submit'>Remove</button></form></div></td></tr>"
                )
            sections.append("</tbody></table></div>")
        else:
            sections.append(
                "<div class='empty'>There are no explicit rules. All tool calls are blocked by default.</div>"
            )
        if runtime is None:
            sections.append("<div class='empty'>No MCP upstream is connected yet.</div>")
        elif catalog_error:
            sections.append("<div class='notice'>One or more upstream tool catalogs could not be loaded.</div>")
        if policy is not None:
            sections.append(self._rule_form(csrf, catalog, editing_rule))
        sections.append("</section>")

        demo_tools = (
            ("echo", "Allowed echo", "Send a harmless message through its allow rule."),
            ("write_note", "Scoped note write", "The rule allows only names beginning with agentfence-demo-."),
            ("unmatched_write", "Unmatched note write", "This uses a different note name and should be blocked by default."),
            ("delete_note", "Explicit block", "The delete_note rule blocks this call before it reaches the demo server."),
        )
        demo_rows = []
        demo_action = {
            "echo": ("demo", "echo", {"message": "Hello from the AgentFence rule-based live demo."}),
            "write_note": (
                "demo", "write_note", {"name": "agentfence-demo-preview", "text": "Allowed by a scoped demo rule."}
            ),
            "unmatched_write": (
                "demo", "write_note", {"name": "unmatched-preview", "text": "This should not be written."}
            ),
            "delete_note": (
                "demo", "delete_note", {"name": "agentfence-demo-missing"}
            ),
        }
        for scenario, label, description in demo_tools:
            upstream, tool_name, _arguments = demo_action[scenario]
            matched_rules = policy.rules_for(upstream, tool_name) if policy else ()
            listed_action = "Rule-based" if matched_rules else "Block by default"
            badge_class = "allow" if any(rule.action == "allow" for rule in matched_rules) else "deny"
            demo_rows.append(
                "<tr><td data-label='Scenario'><h3>"
                + html.escape(label)
                + "</h3><code>"
                + html.escape(upstream + "__" + tool_name)
                + "</code></td><td data-label='Policy'><span class='pill "
                + badge_class
                + "'>"
                + listed_action
                + "</span></td><td data-label='What happens'>"
                + html.escape(description)
                + "</td><td data-label='Run'><form method='post' action='/demo/call'>"
                "<input type='hidden' name='csrf' value='"
                + csrf
                + "'><input type='hidden' name='scenario' value='"
                + html.escape(scenario, quote=True)
                + "'><button class='button button-quiet' type='submit'>Run scenario</button></form></td></tr>"
            )
        sections.append(
            "<section class='section' id='live-demo' aria-labelledby='demo-heading'><div class='section-head'>"
            "<div><h2 id='demo-heading'>Rule engine demo</h2><p class='muted'>"
            "Each scenario calls the same gateway handler used by MCP. The result comes from the current rules.</p></div>"
            "<span class='section-note'>Local demo MCP server</span></div>"
            "<div class='table-scroll'><table class='tool-table'><thead><tr><th>Scenario</th><th>Policy</th>"
            "<th>What happens</th><th>Try it</th></tr></thead><tbody>"
            + "".join(demo_rows)
            + "</tbody></table></div>"
        )
        if self.demo_runs:
            sections.append(
                "<h3 class='subsection-heading'>Recent demo activity</h3><div class='table-scroll'>"
                "<table class='activity-table'><thead><tr><th>Outcome</th><th>Tool</th><th>Detail</th></tr></thead><tbody>"
            )
            for run in reversed(self.demo_runs[-8:]):
                status_class = "allow" if run["status"] == "Allowed" else "deny"
                sections.append(
                    "<tr><td data-label='Outcome'><span class='pill "
                    + status_class
                    + "'>"
                    + html.escape(run["status"])
                    + "</span></td><td data-label='Tool'><strong>"
                    + html.escape(run["tool"])
                    + "</strong></td><td data-label='Detail'>"
                    + html.escape(run["detail"])
                    + "</td></tr>"
                )
            sections.append("</tbody></table></div>")
        else:
            sections.append("<div class='empty activity-empty'>Run a scenario to see its decision and result here.</div>")
        sections.append("</section>")

        schemas = self.audit.list_tool_schemas()
        sections.append(
            "<section class='section' id='schemas' aria-labelledby='schemas-heading'><div class='section-head'>"
            f"<h2 id='schemas-heading'>Tool schema registry <span class='heading-count'>{len(schemas)}</span></h2>"
            f"<span class='section-note'>{len(schemas)} records</span></div>"
        )
        if schemas:
            sections.append(
                "<div class='table-scroll'><table class='schema-table'><thead><tr><th>Tool</th>"
                "<th>Status</th><th>Tool contract SHA-256</th><th>Review</th></tr></thead><tbody>"
            )
        for row in schemas:
            status_value = row["status"]
            status_class = "deny" if status_value == "drift" else "allow"
            review = "<span class='muted'>No review needed</span>"
            if status_value == "drift":
                contract = "Current tool contract is unavailable."
                runtime = self.runtime_slot.current
                if runtime is not None:
                    try:
                        current_tool = await runtime.get_tool(row["upstream"], row["tool"])
                        if current_tool is not None:
                            contract = json.dumps(
                                {
                                    "name": current_tool.name,
                                    "description": current_tool.description,
                                    "inputSchema": current_tool.input_schema,
                                },
                                indent=2,
                                ensure_ascii=False,
                            )
                    except Exception:
                        pass
                review = (
                    "<details class='schema-details'><summary>Inspect published contract</summary><pre class='code-panel measured'>"
                    + html.escape(contract)
                    + "</pre></details><form method='post' action='/schemas/trust'>"
                    "<input type='hidden' name='upstream' value='"
                    + html.escape(row["upstream"], quote=True)
                    + "'><input type='hidden' name='tool' value='"
                    + html.escape(row["tool"], quote=True)
                    + "'><input type='hidden' name='csrf' value='"
                    + csrf
                    + "'><button class='button button-primary' type='submit'>Trust current schema</button></form>"
                )
            sections.append(
                "<tr><td data-label='Tool'><strong>"
                + html.escape(row["upstream"] + " / " + row["tool"])
                + "</strong></td><td data-label='Status'><span class='pill "
                + status_class
                + "'>"
                + html.escape(status_value.capitalize())
                + "</span></td><td data-label='Tool contract SHA-256'><code class='hash'>"
                + html.escape(row["schema_sha256"])
                + "</code></td><td data-label='Review'><div class='review-actions'>"
                + review
                + "</div></td></tr>"
            )
        if schemas:
            sections.append("</tbody></table></div>")
        else:
            sections.append("<div class='empty'>No tool schema records are available.</div>")
        sections.append("</section>")

        events = self.audit.recent_events(40)
        sections.append(
            "<section class='section' id='audit' aria-labelledby='audit-heading'><div class='section-head'>"
            "<div><h2 id='audit-heading'>Recent audit events</h2><p class='muted'>"
            "Historical events from the earlier approval workflow remain in this append-only log; current calls never wait for approval.</p></div>"
            "<span class='section-note'>Latest 40</span></div>"
        )
        if events:
            sections.append(
                "<div class='table-scroll'><table class='audit-table'><thead><tr>"
                "<th>Time</th><th>Event</th><th>Tool</th><th>Outcome</th><th>Detail</th>"
                "</tr></thead><tbody>"
            )
        for row in events:
            sections.append(
                "<tr><td class='measured' data-label='Time'>"
                + html.escape(row["created_at"])
                + "</td><td data-label='Event'>"
                + html.escape(row["event_type"])
                + "</td><td data-label='Tool'>"
                + html.escape(row["upstream"] + "/" + row["tool"])
                + "</td><td data-label='Outcome'>"
                + html.escape(row["outcome"])
                + "</td><td data-label='Detail'>"
                + html.escape(row["detail"])
                + "</td></tr>"
            )
        if events:
            sections.append("</tbody></table></div>")
        else:
            sections.append("<div class='empty'>No audit events have been recorded.</div>")
        sections.append("</section>")
        sections.append(
            "<footer class='footer'><ul class='system-facts'><li>Loopback only</li>"
            "<li>SQLite audit trail</li><li>Unmatched calls block by default</li></ul></footer></main>"
        )
        return self._response(
            self._page("Firewall rules", "\n".join(sections), authenticated=True, csrf=csrf)
        )

    async def _rule_error(self, message: str, status_code: int = 400) -> Response:
        body = self._page(
            "Rule update",
            "<main class='workspace'><section class='section'><h1>Rule was not changed</h1><p class='notice'>"
            + html.escape(message)
            + "</p><a class='button button-quiet' href='/#rules'>Return to rules</a></section></main>",
            authenticated=True,
        )
        return self._response(body, status_code)

    async def save_rule(self, request: Request) -> Response:
        session = self._read_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not self._same_origin(request):
            return self._response("Request origin rejected.", 403)
        form = await self._form(request)
        if not hmac.compare_digest(str(form.get("csrf", "")), str(session.get("csrf", ""))):
            return self._response("CSRF token rejected.", 403)
        runtime = self.runtime_slot.current
        if runtime is None:
            return await self._rule_error("No MCP upstream is connected.", 503)

        name = str(form.get("name", "")).strip()
        tool_key = str(form.get("tool_key", ""))
        if "::" not in tool_key:
            return await self._rule_error("Choose a published upstream tool.")
        upstream, tool_name = tool_key.split("::", 1)
        if runtime.upstream_config(upstream) is None:
            return await self._rule_error("The selected upstream is not configured.")
        try:
            tool = await runtime.get_tool(upstream, tool_name)
        except Exception:
            tool = None
        if tool is None:
            return await self._rule_error("The selected tool is not currently published upstream.", 409)

        action = str(form.get("action", ""))
        if action not in {"allow", "block"}:
            return await self._rule_error("Rule action must be Allow or Block.")
        conditions = []
        for index in range(1, CONDITION_ROWS + 1):
            path = str(form.get(f"condition_path_{index}", "")).strip()
            operator = str(form.get(f"condition_operator_{index}", "")).strip()
            raw_value = str(form.get(f"condition_value_{index}", ""))
            if not path and not operator and not raw_value:
                continue
            if not path or operator not in dict(CONDITION_OPERATORS):
                return await self._rule_error(f"Complete the argument path and operator for condition {index}.")
            if operator in {"exists", "missing"}:
                if raw_value:
                    return await self._rule_error(f"Condition {index} does not use a value.")
                value = None
            elif operator in {"equals", "not_equals"}:
                try:
                    value = json.loads(raw_value)
                except (ValueError, TypeError):
                    value = raw_value
            else:
                value = raw_value
            try:
                conditions.append(
                    ArgumentCondition.model_validate(
                        {"path": path, "operator": operator, "value": value}
                    ).model_dump(mode="json")
                )
            except Exception as exc:
                return await self._rule_error(f"Condition {index} is invalid: {exc}")

        schema_raw = str(form.get("arguments_schema", "")).strip()
        arguments_schema = None
        if schema_raw:
            try:
                arguments_schema = json.loads(schema_raw)
            except (ValueError, TypeError):
                return await self._rule_error("Advanced argument schema must be valid JSON.")
            if not isinstance(arguments_schema, dict):
                return await self._rule_error("Advanced argument schema must be a JSON object.")

        try:
            snapshot = load_policy(self.policy_path)
            current_id = str(form.get("rule_id", "")).strip()
            existing = snapshot.rule_by_id(current_id) if current_id else None
            if current_id and existing is None:
                return await self._rule_error("The rule you tried to edit no longer exists.", 409)
            rule = PolicyRule.model_validate(
                {
                    "id": current_id or f"rule-{uuid.uuid4().hex[:12]}",
                    "name": name,
                    "upstream": upstream,
                    "tool": tool_name,
                    "action": action,
                    "conditions": conditions,
                    "arguments_schema": arguments_schema,
                }
            )
            rules = [item.model_dump(mode="json", exclude_none=True) for item in snapshot.rules]
            if existing:
                rules = [rule.model_dump(mode="json", exclude_none=True) if item["id"] == current_id else item for item in rules]
            else:
                rules.append(rule.model_dump(mode="json", exclude_none=True))
            updated = PolicyFile.model_validate({"version": 2, "rules": rules})
            self._write_policy(updated.model_dump(mode="json", exclude_none=True))
        except Exception as exc:
            return await self._rule_error(f"Policy validation failed; no change was saved ({type(exc).__name__}).", 400)

        self.audit.append_event(
            event_type="policy_rule",
            upstream=upstream,
            tool=tool_name,
            outcome=action,
            detail=f"rule {'updated' if existing else 'added'}: {rule.id}",
        )
        return RedirectResponse("/#rules", status_code=303)

    async def delete_rule(self, request: Request) -> Response:
        session = self._read_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not self._same_origin(request):
            return self._response("Request origin rejected.", 403)
        form = await self._form(request)
        if not hmac.compare_digest(str(form.get("csrf", "")), str(session.get("csrf", ""))):
            return self._response("CSRF token rejected.", 403)
        rule_id = str(form.get("rule_id", ""))
        try:
            snapshot = load_policy(self.policy_path)
            removed = snapshot.rule_by_id(rule_id)
            if removed is None:
                return await self._rule_error("That rule no longer exists.", 404)
            rules = [
                rule.model_dump(mode="json", exclude_none=True)
                for rule in snapshot.rules
                if rule.id != rule_id
            ]
            updated = PolicyFile.model_validate({"version": 2, "rules": rules})
            self._write_policy(updated.model_dump(mode="json", exclude_none=True))
        except Exception as exc:
            return await self._rule_error(f"Policy could not be updated ({type(exc).__name__}).", 500)
        self.audit.append_event(
            event_type="policy_rule",
            upstream=removed.upstream,
            tool=removed.tool,
            outcome="removed",
            detail=f"rule removed: {removed.id}",
        )
        return RedirectResponse("/#rules", status_code=303)

    async def run_demo(self, request: Request) -> Response:
        session = self._read_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not self._same_origin(request):
            return self._response("Request origin rejected.", 403)
        form = await self._form(request)
        if not hmac.compare_digest(str(form.get("csrf", "")), str(session.get("csrf", ""))):
            return self._response("CSRF token rejected.", 403)
        scenario = str(form.get("scenario", ""))
        if scenario not in {"echo", "write_note", "unmatched_write", "delete_note"}:
            return self._response("Unknown demo scenario.", 400)
        runtime = self.runtime_slot.current
        if runtime is None or runtime.upstream_config("demo") is None or self.gateway_service is None:
            return self._response("The demo MCP upstream is not configured.", 503)

        run_id = uuid.uuid4().hex[:8]
        target_tool = "write_note" if scenario == "unmatched_write" else scenario
        if scenario == "echo":
            arguments = {"message": "Hello from the AgentFence rule-based live demo."}
        elif scenario == "write_note":
            arguments = {
                "name": f"agentfence-demo-{run_id}",
                "text": "Created by the AgentFence demo after matching an argument rule.",
            }
        elif scenario == "unmatched_write":
            arguments = {
                "name": f"unmatched-demo-{run_id}",
                "text": "This call is expected to be blocked by the default rule.",
            }
        else:
            arguments = {"name": f"agentfence-demo-missing-{run_id}"}
        run = {
            "tool": f"demo__{target_tool}",
            "status": "Running",
            "detail": "Submitted to the firewall rule engine.",
        }
        self.demo_runs.append(run)
        self.demo_runs = self.demo_runs[-12:]
        await self._execute_demo_call(run, target_tool, arguments)
        return RedirectResponse("/#live-demo", status_code=303)

    async def _execute_demo_call(
        self,
        run: dict[str, str],
        tool_name: str,
        arguments: dict[str, str],
    ) -> None:
        try:
            if self.gateway_service is None:
                raise RuntimeError("gateway service is not ready")
            result = await self.gateway_service.on_call_tool(
                None,
                types.CallToolRequestParams(name=f"demo__{tool_name}", arguments=arguments),
            )
            result_text = " ".join(
                str(block.text) for block in result.content if getattr(block, "text", None)
            ).strip()
            if result.is_error:
                blocked_signals = (
                    "rule",
                    "default block",
                    "security filter",
                    "arguments do not match",
                    "schema changed",
                    "not configured",
                )
                run["status"] = "Blocked" if any(signal in result_text.lower() for signal in blocked_signals) else "Tool error"
                run["detail"] = result_text or "The gateway returned an error for this call."
            else:
                run["status"] = "Allowed"
                run["detail"] = result_text or "The upstream tool completed successfully."
        except Exception:
            run["status"] = "Tool error"
            run["detail"] = "The demo call failed inside the gateway; see the audit events below."

    async def trust_schema(self, request: Request) -> Response:
        session = self._read_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not self._same_origin(request):
            return self._response("Request origin rejected.", 403)
        form = await self._form(request)
        if not hmac.compare_digest(str(form.get("csrf", "")), str(session.get("csrf", ""))):
            return self._response("CSRF token rejected.", 403)
        runtime = self.runtime_slot.current
        if runtime is None:
            return self._response("MCP upstreams are not available.", 503)
        upstream = form.get("upstream", "")
        tool_name = form.get("tool", "")
        try:
            tool = await runtime.get_tool(upstream, tool_name)
        except Exception:
            tool = None
        if tool is None:
            return self._response("Current upstream schema could not be loaded.", 409)
        self.audit.trust_tool_schema(upstream, tool_name, tool.schema_sha256)
        self.audit.append_event(
            event_type="tool_schema",
            upstream=upstream,
            tool=tool_name,
            outcome="reapproved",
            detail="operator reviewed and trusted current published schema",
        )
        return RedirectResponse("/#schemas", status_code=303)

    def _write_policy(self, policy: dict) -> None:
        validated = PolicyFile.model_validate(policy)
        serialized = yaml.safe_dump(
            validated.model_dump(mode="json", exclude_none=True),
            sort_keys=False,
            allow_unicode=True,
        )
        parent = self.policy_path.parent
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{self.policy_path.name}.", suffix=".tmp", dir=parent
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                file.write(serialized)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary_name, self.policy_path)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
            raise

    async def logout(self, request: Request) -> Response:
        session = self._read_session(request)
        if session is None:
            return RedirectResponse("/login", status_code=303)
        if not self._same_origin(request):
            return self._response("Request origin rejected.", 403)
        form = await self._form(request)
        if not hmac.compare_digest(str(form.get("csrf", "")), str(session.get("csrf", ""))):
            return self._response("CSRF token rejected.", 403)
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(COOKIE_NAME, path="/")
        return response

    def routes(self) -> list[Route]:
        return [
            Route("/", self.home, methods=["GET"]),
            Route("/login", self.login_page, methods=["GET"]),
            Route("/login", self.login, methods=["POST"]),
            Route("/demo/call", self.run_demo, methods=["POST"]),
            Route("/rules/save", self.save_rule, methods=["POST"]),
            Route("/rules/delete", self.delete_rule, methods=["POST"]),
            Route("/schemas/trust", self.trust_schema, methods=["POST"]),
            Route("/logout", self.logout, methods=["POST"]),
        ]

    @staticmethod
    async def _form(request: Request) -> dict[str, str]:
        body = await request.body()
        if len(body) > 65536:
            return {}
        try:
            parsed = parse_qs(body.decode("utf-8", errors="strict"), keep_blank_values=True)
        except (UnicodeDecodeError, ValueError):
            return {}
        return {key: values[0] for key, values in parsed.items() if values}
