"""Frontend static hygiene: Korean i18n completeness and zero hardcoded/internal wording."""

import pathlib
import re
import unittest

import support  # noqa: F401  pylint: disable=unused-import  (puts src/ on sys.path)

from controlplane import caps_client
from controlplane.services import caps_identity, caps_policy, users

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WEB_ROOT = REPO_ROOT / "src" / "web"
JS_ROOT = WEB_ROOT / "assets" / "js"
KO_PATH = JS_ROOT / "i18n" / "ko.js"


def _unescape_js(raw: str) -> str:
    s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), raw)
    s = s.replace(r"\n", "\n")
    s = re.sub(r'\\([\'\"\\])', r"\1", s)
    return s


def _extract_ko_keys(src: str):
    keys = []
    key_re = re.compile(r"^\s*(['\"])((?:\\.|(?!\1)[^\n])*)\1\s*:", re.MULTILINE)
    for m in key_re.finditer(src):
        keys.append(_unescape_js(m.group(2)))
    return keys


class FrontendHygieneTest(unittest.TestCase):
    def test_static_telemetry_catalog_removed(self):
        self.assertFalse(
            (REPO_ROOT / "src" / "controlplane" / "services" / "telemetry_catalog.py").exists(),
            "telemetry_catalog.py must remain removed in favor of dynamic telemetry profiling",
        )

    def test_no_internal_or_hardcoded_strings_in_web(self):
        banned = (
            "젯스키",
            "Jetski",
            "jetski",
            "telemetry_catalog",
            "04:00 KST",
            "krwPerMillion",
            "MAX_LOG_READ",
            "USD/KRW",
            "dailyHourLocal",
            "Baseline Reference",
        )
        for path in sorted(WEB_ROOT.rglob("*")):
            if not path.is_file() or path.suffix not in {".js", ".html", ".css"}:
                continue
            text = path.read_text(encoding="utf-8")
            for term in banned:
                self.assertNotIn(term, text, f"Banned hardcoded/internal string {term!r} found in {path}")

    def test_korean_dictionary_has_no_duplicates_and_covers_all_ui_strings(self):
        ko_src = KO_PATH.read_text(encoding="utf-8")
        keys = _extract_ko_keys(ko_src)
        seen = set()
        dups = []
        for k in keys:
            if k in seen:
                dups.append(k)
            seen.add(k)
        self.assertEqual(dups, [], f"Duplicate keys in ko.js: {dups[:10]}")

        call_re = re.compile(r"\bt\(\s*(['\"])((?:\\.|(?!\1)[^\n])*)\1")
        missing = []
        for js_file in sorted(JS_ROOT.rglob("*.js")):
            if js_file == KO_PATH:
                continue
            src = js_file.read_text(encoding="utf-8")
            for m in call_re.finditer(src):
                key = _unescape_js(m.group(2))
                if key not in seen:
                    missing.append((js_file.name, key))
        self.assertEqual(missing, [], f"Missing Korean translations in ko.js: {missing[:15]}")

    def test_labels_in_constant_maps_and_server_templates_are_translated(self):
        """Labels reach t() through constant maps (t(REASON_LABELS[r])) and server text through the templates of
        core/messages.js; the t('literal') scan above cannot see either."""
        keys = set(_extract_ko_keys(KO_PATH.read_text(encoding="utf-8")))
        str_re = re.compile(r"(['\"])((?:\\.|(?!\1)[^\n])*)\1")
        maps = {
            "core/components.js": ("STATUS_TONES",),
            "pages/antigravity.js": ("GATE_TEXT", "REASON_LABELS", "TRIGGER_LABELS", "RULE_HINTS", "PRICE_SOURCE_LABELS", "PERIODS", "WEEKDAYS"),
            "pages/_shared.js": ("CAP_REASON_LABELS", "ACTION_LABELS", "COMPARED_TO_DEFAULT_LABELS"),
            "pages/_accounts.js": ("PREVIEW_REASONS", "PROTECTED_REASONS", "ON_LIMIT_LABELS", "ON_LIMIT_HELP"),
            "pages/settings.js": ("PROTECTION_TEXT",),
            "pages/gemini_features.js": ("GROUPS", "FEATURES", "MODEL_GROUPS", "STATE_LABELS", "MODEL_STATE_LABELS",
                                         "ROW_ACTIONS", "MODEL_ROW_ACTIONS", "RESULT_LABELS", "ERROR_HINTS"),
            "pages/gemini_devtools.js": ("SETTING_GROUPS", "FILE_POLICY_LABELS", "TERMINAL_POLICY_LABELS",
                                         "JS_POLICY_LABELS", "MODEL_AVAIL_LABELS"),
        }
        missing = []
        for rel, names in maps.items():
            src = (JS_ROOT / rel).read_text(encoding="utf-8")
            for name in names:
                m = re.search(r"^const %s = (.*?);$" % name, src, re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(m, f"{name} not found in {rel}")
                for sm in str_re.finditer(m.group(1)):
                    text = _unescape_js(sm.group(2))
                    # Identifiers (period ids, gate ids) are not shown; labels start upper-case or contain a space.
                    if (text[:1].isupper() and not re.fullmatch(r"[A-Z0-9_]+", text)) or " " in text:
                        if text not in keys:
                            missing.append((rel, name, text))
        messages = (JS_ROOT / "core" / "messages.js").read_text(encoding="utf-8")
        for m in re.finditer(r",\s*(['\"])((?:\\.|(?!\1)[^\n])*)\1\],\s*$", messages, re.MULTILINE):
            text = _unescape_js(m.group(2))
            if text not in keys:
                missing.append(("core/messages.js", "TEMPLATES", text))
        for m in re.finditer(r"^\s+\w+: (['\"])((?:\\.|(?!\1)[^\n])*)\1,\s*$", messages, re.MULTILINE):
            text = _unescape_js(m.group(2))
            if text not in keys:
                missing.append(("core/messages.js", "CODES", text))
        self.assertEqual(missing, [], f"Missing Korean translations in ko.js: {missing[:15]}")

    def test_caps_server_sentences_are_localized(self):
        """Caps API gate details and Caps BFF notices reach the UI verbatim; each needs a ko.js entry or a
        core/messages.js template whose target is in ko.js (the gate detail formats follow usage_caps_api
        services/caps.py)."""
        keys = set(_extract_ko_keys(KO_PATH.read_text(encoding="utf-8")))
        messages = (JS_ROOT / "core" / "messages.js").read_text(encoding="utf-8")
        templates = []
        for m in re.finditer(r"^\s*\[/(.+)/, (['\"])((?:\\.|(?!\2)[^\n])*)\2\],\s*$", messages, re.MULTILINE):
            templates.append((re.compile(m.group(1).replace("\\/", "/")), _unescape_js(m.group(3))))
        samples = [
            "11 license configuration(s) found (global, us, eu)",
            "3 license configuration(s) found",
            "Caps API 1.4.0 reachable",
            "Caps API 1.4.0 reachable; it counts usage days in UTC and this workspace in Asia/Seoul, so daily totals "
            "can cover slightly different hours. Set the Caps API workspace time zone to Asia/Seoul.",
            "The Caps API is unreachable or refused the key (unauthenticated).",
            "The Caps API is unavailable; showing its last answer from 4 minutes ago.",
            "2 project budget(s) differ from the Caps API project caps and 1 project cap(s) exist only in the Caps "
            "API. Saving the budgets syncs the differing ones; manage the caps that exist only in the Caps API "
            "there, or add a matching project budget here.",
            "Managed IAM Deny v2 policies read at 3 attachment point(s).",
            "12 usage log records in current window.",
            "0 planned blocks/suspensions within budget of 10 per run.",
            "14 planned blocks/suspensions exceed budget 10; 4 deferred to next run.",
            "3 suspension(s) held because attachment point would exceed 2500 denied principals.",
            "3 suspension(s) held because the deny capacity of 5000 people would be exceeded.",
            "2100 denied principals (warning threshold 2000, hard limit 2500).",
            "4100 denied principals (warning threshold 4000, capacity 5000).",
            "0 denied principals per attachment point (limit 2500).",
            "2503 denied principals (capacity 5000).",
            "At most 2503 people per attachment point; the limit is 5000.",
            "4200 people at projects/demo-proj; a warning starts at 4000 and the limit is 5000.",
            "1200 new suspensions wait because projects/demo-proj would go over the limit of 5000 people.",
            "0 people at projects/demo-proj; a warning starts at 0 and the limit is 0.",
            "3 new suspensions wait because projects/demo-proj would go over the limit of 0 people.",
            "Surge guard held automatic suspensions (>= 10 users and >= 50% of population).",
            "Surge guard passed (threshold: >= 10 users and >= 50%).",
        ]
        fixed = [
            "Telemetry unavailable, empty, or truncated; usage-based restores are withheld (period resets still "
            "restore).",
            "Notify-only mode: no IAM policy read or written.",
            "IAM Deny v2 blocks access granted via groups, domains, Workforce Identity, and inherited roles.",
            "The Caps API is unavailable, so the change was not applied. Try again later.",
            "Spend caps are off. A Caps API hard cap denies every identity in the project, so turn spend caps on in "
            "Settings first.",
            "Unified governance for Gemini Enterprise and Gemini Platform",
            "The connected Caps API does not support the exclude_included_quota policy toggle (requires Caps API "
            "v1.5.0+). Other policy changes were applied.",
        ]
        # Refusals of cap policy saves and service account writes (services/caps_policy.py, caps_identity.py, users.py).
        fixed += list(caps_policy.MESSAGES.values()) + [m for m in caps_client.PASSED_CODES.values() if m]
        fixed += [caps_identity.SUBJECTS_OFF_MESSAGE] + list(users.ACCOUNT_NOTES.values())
        samples.append(caps_identity.PROTECTED_MESSAGE % "runner@demo-project.iam.gserviceaccount.com")
        unmatched = [s for s in samples
                     if s not in keys and not any(rx.search(s) and key in keys for rx, key in templates)]
        unmatched += [s for s in fixed if s not in keys]
        self.assertEqual(unmatched, [], f"Caps server sentences without a Korean rendering: {unmatched}")

    def test_no_raw_html_injection_sinks_in_web_js(self):
        sink_re = re.compile(r"\.\s*(?:innerHTML|outerHTML|insertAdjacentHTML)\b")
        offenders = []
        for js_file in sorted(JS_ROOT.rglob("*.js")):
            for lineno, line in enumerate(js_file.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("//", 1)[0]
                if code.lstrip().startswith("*"):
                    continue
                if sink_re.search(code):
                    offenders.append(f"{js_file.relative_to(REPO_ROOT)}:{lineno}")
        self.assertEqual(offenders, [], f"Disallowed raw HTML sinks found: {offenders}")

    def test_phase1_quota_pricing_toggle_and_overage_contracts(self):
        agy = (JS_ROOT / "pages" / "antigravity.js").read_text(encoding="utf-8")
        shared = (JS_ROOT / "pages" / "_shared.js").read_text(encoding="utf-8")
        users = (JS_ROOT / "pages" / "users.js").read_text(encoding="utf-8")
        models = (JS_ROOT / "pages" / "models.js").read_text(encoding="utf-8")
        settings = (JS_ROOT / "pages" / "settings.js").read_text(encoding="utf-8")
        devtools = (JS_ROOT / "pages" / "gemini_devtools.js").read_text(encoding="utf-8")
        ko = KO_PATH.read_text(encoding="utf-8")

        for src_key in ("official_sku", "override", "cloud_billing_catalog", "billing", "catalog", "manual"):
            self.assertIn(f"{src_key}:", agy, f"Missing price source mapping {src_key!r} in antigravity.js")
        self.assertIn("pricing.source === 'caps_api'", agy)
        self.assertIn("quotaToggleSupported", agy)
        self.assertIn("exclude_included_quota", agy)

        # Default editPolicy must not expose legacy capModelSelect; only editCreditPolicy keeps it for upgrades.
        edit_pol_body = agy.split("async function editPolicy(", 1)[1]
        self.assertNotIn("capModelSelect(", edit_pol_body)
        self.assertIn("capModelSelect(", agy.split("async function editCreditPolicy(", 1)[1].split("async function editPolicy(", 1)[0])

        # Exact English & Korean toggle label must match in antigravity.js, settings.js, and ko.js.
        toggle_en = "Exempt included seat quota (Regular Quota = $0; bill Overage only)"
        toggle_ko = "좌석 기본 쿼터(Regular Quota) $0 면제 (Overage만 과금)"
        self.assertIn(toggle_en, agy)
        self.assertIn(toggle_en, settings)
        self.assertIn(f'"{toggle_en}": "{toggle_ko}"', ko)
        self.assertIn("isLegacyCredit", settings)
        self.assertIn("exclude_included_quota", settings)

        # Unified quotaBreakdown & costBasis across _shared.js, users.js, models.js.
        for key in ("excludeIncludedQuota", "includedBilledCost", "includedWaivedCost", "costBasisBadge"):
            self.assertIn(key, shared)
        for basis in ("billing_export", "list_price", "contract_price", "included_quota", "mixed", "unpriced"):
            self.assertIn(f"'{basis}'", shared)
        self.assertIn("extractQuota", users)
        self.assertIn("costBasisBadge", models)
        self.assertIn("quotaCostCell", models)
        self.assertIn("Regular Quota vs Overage", models)

        # ProjectOverageConfig + legacy fallback in gemini_devtools.js.
        for key in ("project_overage_config", "dev_tools_config_legacy", "unavailable", "tierConfigs"):
            self.assertIn(key, devtools)

        # Regression (#32 Defect #3 / Screenshot 1): extractQuota must strictly gate split flags on
        # hasIncluded (incTok > 0 || incReqs > 0) and never infer Included + Overage from basis === 'mixed' alone.
        extract_fn = shared.split("export function extractQuota(", 1)[1].split("\nexport function ", 1)[0]
        self.assertIn("const hasIncluded = incTok > 0 || incReqs > 0;", extract_fn)
        self.assertIn("const isWaivedOnly = hasIncluded &&", extract_fn)
        self.assertIn("const isWaivedMixed = hasIncluded &&", extract_fn)
        self.assertIn("const isIncludedOnly = hasIncluded &&", extract_fn)
        self.assertIn("const isMixed = hasIncluded &&", extract_fn)
        self.assertNotIn("excludeIncludedQuota && (basis === 'mixed'", extract_fn)
        self.assertIn("if (!q || !q.hasIncluded) return null;", shared)
        self.assertIn("Mixed pricing", shared)

    def test_phase3_commercial_ux_and_phase2_schema_contracts(self):
        css = (WEB_ROOT / "assets" / "css" / "app.css").read_text(encoding="utf-8")
        shared = (JS_ROOT / "pages" / "_shared.js").read_text(encoding="utf-8")
        users = (JS_ROOT / "pages" / "users.js").read_text(encoding="utf-8")
        models = (JS_ROOT / "pages" / "models.js").read_text(encoding="utf-8")
        agy = (JS_ROOT / "pages" / "antigravity.js").read_text(encoding="utf-8")
        settings = (JS_ROOT / "pages" / "settings.js").read_text(encoding="utf-8")
        main_js = (JS_ROOT / "main.js").read_text(encoding="utf-8")
        chargeback = (JS_ROOT / "pages" / "chargeback.js").read_text(encoding="utf-8")

        # Screenshot 1: nowrap tabular cost cells, 2-color quota mini bar, quiet model dots (no repeated orange chips).
        self.assertIn("flex-wrap: nowrap;", css)
        self.assertIn(".quota-mini-bar", css)
        self.assertIn(".model-cost-dot", css)
        self.assertIn("export function quotaMiniBar(", shared)
        self.assertIn("export function policySourceBadges(", shared)
        self.assertIn("export function policyChain(", shared)
        self.assertNotIn("['quota-mini-tag', 'mixed']", shared)
        self.assertIn("quotaMiniBar", users)
        self.assertIn("policySourceBadges", users)
        self.assertIn("quotaMiniBar", models)

        # User 360 Drawer Phase 2 wiring (mergeUserDetail + projectsBreakdown + groupsInfo).
        merge_fn = shared.split("function mergeUserDetail(", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("projectsBreakdown: c.projectsBreakdown || null", merge_fn)
        self.assertIn("groupsInfo: c.groupsInfo || null", merge_fn)
        self.assertIn("function userProjectsCard(", shared)
        self.assertIn("function userGroupsCard(", shared)

        # Antigravity Controls Phase 2 wiring: IAM Groups import, multi-project caps, reconciliation, vertexLogging.
        self.assertIn("/api/v1/governance/antigravity/iam-groups", agy)
        self.assertIn("openImportIamGroupModal", agy)
        self.assertIn("reconciliationNote", agy)
        self.assertIn("projectCapsEditor", agy)
        self.assertIn("memberDetails", agy)
        self.assertIn("vertexLogging", agy)
        self.assertIn("policySourceBadges", agy)

        # Screenshot 2 & #47 finding: Hub/Pinned/Discovered/Scope + legacy aliases, real displayName, capsCoverage, collapsed audit override.
        for src in ("hub:", "primary:", "pinned:", "configured:", "scope:", "discovered:", "auto_discovered:"):
            self.assertIn(src, settings, f"Missing SOURCE_ORDER entry {src!r} in settings.js")
        self.assertIn("r.displayName || r.name", settings)
        self.assertIn("capsCoverage", settings)
        self.assertIn("capsManaged", settings)
        self.assertIn("Advanced audit log override", settings)
        self.assertIn("displayName", main_js)
        self.assertIn("capsManaged", main_js)

        # Chargeback project budgets preserve & display services/exceptions metadata.
        self.assertIn("budgetMetaPills", chargeback)
        self.assertIn("item.services", chargeback)
        self.assertIn("item.exceptions", chargeback)

        # QA #50 regressions: Caps API v1.5 statuses, healthy enforcementStatus="none", per-project limit sources, reconciliation shapes.
        comps = (JS_ROOT / "core" / "components.js").read_text(encoding="utf-8")
        for st_key in ("over_cap:", "suspended:", "enforced:", "propagating:", "notify_only:"):
            self.assertIn(st_key, comps, f"Missing STATUS_TONES entry {st_key!r} in components.js")
        self.assertIn("p.enforcementStatus !== 'none'", shared)
        for src_key in ("'group_project_cap'", "'user_project_cap'", "'project_default'", "'per_project_scope'"):
            self.assertIn(src_key, shared, f"Missing ruleSourceLabel mapping {src_key} in _shared.js")
        self.assertIn("rec.applied", agy)
        self.assertIn("rec.executed", agy)
        self.assertIn("plan && plan.suspend", agy)
        self.assertIn("Array.isArray(v)", agy)

        # Live edge-case regression (#62): zero-token failed calls with overageRequests > 0 and overageCost == 0
        # must NOT falsely trigger Regular + Overage / orange overage dot when included tokens exist.
        extract_fn = shared.split("export function extractQuota(", 1)[1].split("\nexport function ", 1)[0]
        self.assertIn("explicitOvCost", extract_fn)
        self.assertNotIn("const hasOverageTraffic = ovTok > 0 || ovReqs > 0;", extract_fn)
        self.assertIn("ovReqs > 0 && incTok === 0", extract_fn)

    def test_frontend_critical_audit_regressions(self):
        overview = (JS_ROOT / "pages" / "overview.js").read_text(encoding="utf-8")
        charts = (JS_ROOT / "core" / "charts.js").read_text(encoding="utf-8")
        fmt_js = (JS_ROOT / "core" / "format.js").read_text(encoding="utf-8")
        agy = (JS_ROOT / "pages" / "antigravity.js").read_text(encoding="utf-8")
        finops = (JS_ROOT / "pages" / "finops.js").read_text(encoding="utf-8")
        main_js = (JS_ROOT / "main.js").read_text(encoding="utf-8")

        # Overview Governance Command Center must recognize real backend states (CAPPED_BY_TOOL, BLOCKED_BY_ADMIN,
        # ALL_AI_BLOCKED), real per-user cap fields (u.capUsage, u.caps.costCap), hide empty widgets at bottom,
        # and mount (not append) bodyHost cleanly on refresh/retry.
        for state in ("CAPPED_BY_TOOL", "BLOCKED_BY_ADMIN", "ALL_AI_BLOCKED", "aiBlocked"):
            self.assertIn(state, overview)
        self.assertIn("u.capUsage", overview)
        self.assertIn("u.caps || u.effectiveCap", overview)
        self.assertIn("mount(bodyHost,", overview)
        self.assertIn("hideWhenEmpty: true", overview)

        # donutChart must clamp gap to avoid inverted SVG arcs on tiny slices (< 0.38%).
        self.assertIn("Math.min(gap, sweep * 0.25)", charts)

        # Antigravity inherited group members modal must fall back to u.capUsage; isOverOrBlocked must cover ALL_AI_BLOCKED.
        self.assertIn("isNum(u.capUsage) ? u.capUsage * 100", agy)
        self.assertIn("u.state === 'ALL_AI_BLOCKED'", agy)

        # format.js must guard Intl.NumberFormat / Intl.DateTimeFormat against invalid currency/timezone RangeErrors.
        self.assertIn("opts.timeZone !== 'UTC'", fmt_js)
        self.assertIn("opts.currency !== 'USD'", fmt_js)

        # finops.js credits lineChart must guard d.trend && d.trend.granularity; main.js parseHash must guard decodeURIComponent.
        self.assertNotIn("granularity: d.trend.granularity", finops)
        self.assertIn("try { return decodeURIComponent(x); }", main_js)

    def test_antigravity_commercial_controls_ui_contracts(self):
        agy = (JS_ROOT / "pages" / "antigravity.js").read_text(encoding="utf-8")
        css = (WEB_ROOT / "assets" / "css" / "app.css").read_text(encoding="utf-8")

        # 1. Live enforcement pipeline & G1-G7 safety gates strip
        self.assertIn("liveEnforcementPipelineStrip(", agy)
        self.assertIn("ag-cc", agy)
        self.assertIn("ag-gate-grid", agy)
        self.assertIn("ag-flow-node", agy)
        self.assertIn(".ag-cc", css)
        self.assertIn(".ag-gate-tile", css)
        self.assertIn(".ag-flow-packet", css)
        self.assertIn("prefers-reduced-motion", css)

        # 2. Project hard caps tab & all 4 BFF endpoints
        for ep in (
            "/api/v1/governance/antigravity/project-caps",
            "/api/v1/governance/antigravity/project-caps/lift",
            "/api/v1/governance/antigravity/project-caps/delete",
        ):
            self.assertIn(ep, agy)
        self.assertIn("projectCapsTabSection(", agy)
        self.assertIn("ag-pcard-grid", agy)
        self.assertIn("ag-pcard", agy)
        self.assertIn("agHowItWorks(", agy)
        self.assertIn(".ag-bar-fill.is-prov", css)
        self.assertIn(".ag-ring", css)

        # 3. Post-hoc IAM-Deny model-blocking UI is intentionally removed (GCP IAM Deny cannot block a single model
        # without suspending the entire Antigravity service for the user).
        self.assertNotIn("modelControlTabSection(", agy)
        self.assertNotIn("openModelRuleModal(", agy)

        # 4. Operations quick guide card
        self.assertIn("opsFourAxisGuideCard(", agy)
        self.assertIn("ag-axis-grid", agy)
        self.assertIn(".ag-axis-tile", css)

    def test_antigravity_ux_polish_and_drilldown_contracts(self):
        agy = (JS_ROOT / "pages" / "antigravity.js").read_text(encoding="utf-8")
        css = (WEB_ROOT / "assets" / "css" / "app.css").read_text(encoding="utf-8")

        # 1-2. Redundant top policy strip & live pipeline strip stay removed from main Antigravity page body
        self.assertNotIn("body.append(compactControlBar(", agy)
        self.assertNotIn("body.append(liveEnforcementPipelineStrip(", agy)

        # Viewport scroll containment: .sr-only must never escape .main/.app to stretch document scrollHeight
        self.assertIn(".sr-only { position: fixed; top: 0; left: 0;", css)
        self.assertIn("@media (min-width: 901px) { html, body { overflow: hidden; } }", css)
        users_js = (JS_ROOT / "pages" / "users.js").read_text(encoding="utf-8")
        self.assertNotIn("ag-date-bar", users_js)

        # 3. Dismissible uncovered-projects banner + permanent ops card
        self.assertIn("cp.ag.dismissedCov", agy)
        self.assertIn("projectCoverageOpsCard(", agy)
        self.assertIn(".ag-cov-card", css)

        # 4. Blue 'Bill-all pricing active' top banner removed completely
        self.assertNotIn("Bill-all pricing active", agy)

        # 5. Custom date range pickers in Users & model costs and Project caps
        self.assertIn("createDateRangeControls(", agy)
        self.assertIn("params.start = sDate", agy)
        self.assertIn("params.end = eDate", agy)
        self.assertIn(".ag-date-bar", css)

        # 6. Hierarchical drill-downs (Project -> Models/Groups/Users, Group -> Models/Users)
        self.assertIn("openProjectDrilldownModal(", agy)
        self.assertIn("resolveProjectDrilldown(", agy)
        self.assertIn("resolveGroupDrilldown(", agy)
        self.assertIn("drillModelBarsList(", agy)
        self.assertIn("topModels", agy)
        self.assertIn("memberUsage", agy)
        self.assertIn(".ag-drill-bars", css)
        self.assertIn(".ag-drill-group", css)

        # 7. Scannable policy sections with unlimited default hint
        self.assertIn("ag-pol-sec", agy)
        self.assertIn("Default: No limit (applied only when set)", agy)
        self.assertIn(".ag-pol-sec", css)

    def test_project_cap_services_match_bff_valid_services(self):
        """UI project hard cap checkboxes must match caps_control.VALID_SERVICES 1:1 (never raw *.googleapis.com)."""
        import sys
        src_dir = str(REPO_ROOT / "src")
        if src_dir not in sys.path:
            sys.path.insert(0, src_dir)
        from controlplane.services import caps_control

        agy = (JS_ROOT / "pages" / "antigravity.js").read_text(encoding="utf-8")
        m = re.search(r"const DEFAULT_PROJECT_CAP_SERVICES = \[(.*?)\];", agy, re.DOTALL)
        self.assertIsNotNone(m, "DEFAULT_PROJECT_CAP_SERVICES must be defined in antigravity.js")
        js_services = re.findall(r"['\"]([^'\"]+)['\"]", m.group(1))
        self.assertTrue(js_services, "DEFAULT_PROJECT_CAP_SERVICES must not be empty")
        for svc in js_services:
            self.assertNotIn("googleapis.com", svc, f"Raw API domain {svc!r} cannot be sent to Caps API")
        self.assertEqual(
            set(js_services),
            set(caps_control.VALID_SERVICES),
            f"UI services {js_services} drifted from BFF VALID_SERVICES {sorted(caps_control.VALID_SERVICES)}",
        )

    def test_first_login_password_change_ui_contracts(self):
        login_js = (JS_ROOT / "login.js").read_text(encoding="utf-8")
        main_js = (JS_ROOT / "main.js").read_text(encoding="utf-8")
        self.assertIn("/api/v1/auth/change-password", login_js)
        self.assertIn("changePasswordView(", login_js)
        self.assertIn("requiresPasswordChange(", login_js)
        self.assertIn("minlength: 8", login_js)
        # Login form itself must not block short initial passwords like 'admin'
        pw_form = login_js.split("function passwordFormView(", 1)[1].split("function googleHintNote(", 1)[0]
        self.assertNotIn("minlength", pw_form)
        self.assertIn("mustChangePassword", main_js)
        self.assertIn("password_change_required", main_js)
        self.assertIn("/login?", main_js)

    def test_caps_timezone_mismatch_modal_and_banner_contracts(self):
        main_js = (JS_ROOT / "main.js").read_text(encoding="utf-8")
        css = (WEB_ROOT / "assets" / "css" / "app.css").read_text(encoding="utf-8")
        ko = KO_PATH.read_text(encoding="utf-8")

        # Modal wiring, sessionStorage dismiss key + in-memory fallback, 1-click sync + workspace fallback + legacy CLI fallback
        for marker in (
            "const tzDismissedMem = new Set();",
            "tzDismissedMem.has(key)",
            "tzDismissedMem.add(key)",
            "acp.tzMismatchDismissed.",
            "capsTimezoneMismatchState(",
            "maybeOpenCapsTimezoneModal(",
            "openCapsTimezoneModal(",
            "/api/v1/system/caps-timezone",
            "/api/v1/settings",
            "section: 'workspace'",
            "tz-mismatch-modal",
            "tz-mismatch-banner",
            "tz-compare",
            "tz-fallback",
            "ci-actions",
        ):
            self.assertIn(marker, main_js, f"Missing marker {marker!r} in main.js")

        # CSS classes present for modal comparison, fallback command, clickable banner, and health drawer action
        for css_sel in (
            "dialog.tz-mismatch-modal",
            ".tz-compare",
            ".tz-card-warn",
            ".tz-card-target",
            ".tz-fallback",
            ".banner-clickable",
            ".check-item .ci-actions",
        ):
            self.assertIn(css_sel, css, f"Missing selector {css_sel!r} in app.css")

        # Exact Korean translations for modal title, buttons, and legacy fallback
        for ko_pair in (
            '"Caps API time zone mismatch": "Caps API 시간대 불일치"',
            '"Sync Caps API to {tz} now": "Caps API를 {tz}(으)로 지금 맞추기"',
            '"Set this workspace to {tz}": "이 워크스페이스를 {tz}(으)로 맞추기"',
            '"Later": "나중에 하기"',
            '"Fix now": "지금 맞추기"',
            '"Re-check": "다시 확인"',
        ):
            self.assertIn(ko_pair, ko, f"Missing Korean entry {ko_pair!r} in ko.js")

        # Zero emojis in main.js / app.css
        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        self.assertIsNone(emoji_re.search(main_js), "Emoji found in main.js")
        self.assertIsNone(emoji_re.search(css), "Emoji found in app.css")


if __name__ == "__main__":
    unittest.main()
