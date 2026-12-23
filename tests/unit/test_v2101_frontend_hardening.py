"""v2.10.1 frontend hardening: JS syntax/import balance, CSS/i18n hygiene, DEF-F-13..23 & P2 contracts."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WEB_ROOT = REPO_ROOT / "src" / "web"
JS_ROOT = WEB_ROOT / "assets" / "js"
CSS_PATH = WEB_ROOT / "assets" / "css" / "app.css"
KO_PATH = JS_ROOT / "i18n" / "ko.js"


# Keywords after which a '/' starts a regular expression literal rather than division.
_REGEX_PREV_KEYWORDS = frozenset({
    "return", "case", "throw", "in", "instanceof", "typeof", "void",
    "delete", "do", "else", "of", "new", "yield", "await",
})
_REGEX_PREV_CHARS = frozenset("({[,;=!&|?:~+-*%^<>")
_MATCH_OPEN = {")": "(", "]": "[", "}": "{"}


def _check_js_lexical_balance(src: str, rel_name: str) -> None:
    """Lexer-level check for JS syntax hygiene without requiring Node.js.

    Tracks line/block comments, single/double-quoted strings, nested template literals
    (`...${...}...`), regex literals (including `[...]` character classes), and `()[]{}` balance.
    """
    n = len(src)
    i = 0
    line = 1
    # Stack items: ('(', line) | ('[', line) | ('{', line) | ('${', line)
    stack: list[tuple[str, int]] = []
    # Track last significant token kind for '/' disambiguation: 'expr_end' vs 'other'
    prev_kind = "other"

    def _scan_template_tail(start: int, cur_line: int) -> tuple[int, int]:
        j = start
        ln = cur_line
        while j < n:
            ch = src[j]
            if ch == "\\":
                if j + 1 < n and src[j + 1] == "\n":
                    ln += 1
                j += 2
                continue
            if ch == "`":
                return j + 1, ln
            if ch == "$" and j + 1 < n and src[j + 1] == "{":
                stack.append(("${", ln))
                return j + 2, ln
            if ch == "\n":
                ln += 1
            j += 1
        raise AssertionError(f"{rel_name}:{cur_line}: unterminated template literal")

    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r\f\v":
            i += 1
            continue
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            start_line = line
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    line += 1
                i += 1
            if i + 1 >= n:
                raise AssertionError(f"{rel_name}:{start_line}: unterminated block comment")
            i += 2
            continue
        # Single or double quoted string
        if ch in ("'", '"'):
            quote = ch
            start_line = line
            i += 1
            while i < n and src[i] != quote:
                if src[i] == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if src[i] == "\n":
                    raise AssertionError(f"{rel_name}:{start_line}: unterminated string literal")
                i += 1
            if i >= n:
                raise AssertionError(f"{rel_name}:{start_line}: unterminated string literal")
            i += 1
            prev_kind = "expr_end"
            continue
        # Template literal start
        if ch == "`":
            depth_before = len(stack)
            i, line = _scan_template_tail(i + 1, line)
            prev_kind = "other" if len(stack) > depth_before else "expr_end"
            continue
        # Regex literal vs division
        if ch == "/" and prev_kind == "other":
            start_line = line
            i += 1
            in_class = False
            while i < n:
                rc = src[i]
                if rc == "\\":
                    i += 2
                    continue
                if rc == "[":
                    in_class = True
                elif rc == "]":
                    in_class = False
                elif rc == "/" and not in_class:
                    i += 1
                    while i < n and src[i].isalpha():
                        i += 1
                    break
                elif rc == "\n":
                    raise AssertionError(f"{rel_name}:{start_line}: unterminated regex literal")
                i += 1
            else:
                raise AssertionError(f"{rel_name}:{start_line}: unterminated regex literal")
            prev_kind = "expr_end"
            continue
        # Brackets
        if ch in "([{":
            stack.append((ch, line))
            i += 1
            prev_kind = "other"
            continue
        if ch == "}":
            if not stack:
                raise AssertionError(f"{rel_name}:{line}: unmatched '}}'")
            top, top_line = stack.pop()
            if top == "${":
                depth_before = len(stack)
                i, line = _scan_template_tail(i + 1, line)
                prev_kind = "other" if len(stack) > depth_before else "expr_end"
                continue
            if top != "{":
                raise AssertionError(f"{rel_name}:{line}: mismatched '}}' for '{top}' opened at line {top_line}")
            i += 1
            prev_kind = "expr_end"
            continue
        if ch in ")]":
            if not stack:
                raise AssertionError(f"{rel_name}:{line}: unmatched '{ch}'")
            top, top_line = stack.pop()
            if top != _MATCH_OPEN[ch]:
                raise AssertionError(f"{rel_name}:{line}: mismatched '{ch}' for '{top}' opened at line {top_line}")
            i += 1
            prev_kind = "expr_end"
            continue
        # Identifier / keyword
        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in ("_", "$")):
                j += 1
            word = src[i:j]
            prev_kind = "other" if word in _REGEX_PREV_KEYWORDS else "expr_end"
            i = j
            continue
        # Number literal
        if ch.isdigit():
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in (".", "_")):
                j += 1
            prev_kind = "expr_end"
            i = j
            continue
        # Punctuation / operators
        if ch in ("+", "-") and i + 1 < n and src[i + 1] == ch:
            i += 2
            prev_kind = "expr_end"
            continue
        prev_kind = "other" if ch in _REGEX_PREV_CHARS else "expr_end"
        if ch == "/":
            prev_kind = "other"
        i += 1

    if stack:
        top, top_line = stack[-1]
        raise AssertionError(f"{rel_name}:{top_line}: unclosed '{top}'")


def _unescape_js(raw: str) -> str:
    s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), raw)
    s = s.replace(r"\n", "\n")
    return re.sub(r'\\([\'\"\\])', r"\1", s)


def _extract_ko_map(src: str) -> dict[str, str]:
    out: dict[str, str] = {}
    pair_re = re.compile(
        r"^\s*(['\"])((?:\\.|(?!\1)[^\n])*)\1\s*:\s*(['\"])((?:\\.|(?!\3)[^\n])*)\3",
        re.MULTILINE,
    )
    for m in pair_re.finditer(src):
        out[_unescape_js(m.group(2))] = _unescape_js(m.group(4))
    return out


class FrontendSyntaxAndHygieneTest(unittest.TestCase):
    def test_all_js_files_are_lexically_balanced(self):
        for js_file in sorted(JS_ROOT.rglob("*.js")):
            rel = str(js_file.relative_to(REPO_ROOT))
            _check_js_lexical_balance(js_file.read_text(encoding="utf-8"), rel)

    def test_all_relative_esm_imports_resolve(self):
        import_re = re.compile(r"""(?:from|import)\s*(['"])(\.\.?/[^'"]+)\1""")
        missing = []
        for js_file in sorted(JS_ROOT.rglob("*.js")):
            if js_file == KO_PATH:
                continue
            text = js_file.read_text(encoding="utf-8")
            for m in import_re.finditer(text):
                target = (js_file.parent / m.group(2)).resolve()
                if not target.is_file():
                    missing.append((str(js_file.relative_to(REPO_ROOT)), m.group(2)))
        self.assertEqual(missing, [], f"Broken relative ESM imports: {missing}")

    def test_no_dangerous_sinks_or_emojis_in_web(self):
        sink_re = re.compile(
            r"(?:\.\s*(?:innerHTML|outerHTML|insertAdjacentHTML)\b|\bdocument\.write\s*\(|\beval\s*\(|\bnew\s+Function\s*\()"
        )
        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u26FF]")
        bad_sinks = []
        bad_emojis = []
        for path in sorted(WEB_ROOT.rglob("*")):
            if not path.is_file() or path.suffix not in {".js", ".css", ".html"}:
                continue
            text = path.read_text(encoding="utf-8")
            rel = str(path.relative_to(REPO_ROOT))
            for lineno, line in enumerate(text.splitlines(), 1):
                code = line.split("//", 1)[0]
                if code.lstrip().startswith("*"):
                    continue
                if path.suffix == ".js" and sink_re.search(code):
                    bad_sinks.append(f"{rel}:{lineno}")
                if emoji_re.search(line):
                    bad_emojis.append(f"{rel}:{lineno}")
        self.assertEqual(bad_sinks, [], f"Dangerous JS sinks found: {bad_sinks}")
        self.assertEqual(bad_emojis, [], f"Emoji found in src/web: {bad_emojis}")

    def test_css_has_global_hidden_and_balanced_braces(self):
        css = CSS_PATH.read_text(encoding="utf-8")
        self.assertIn("[hidden] { display: none !important; }", css)
        self.assertIn(".field-warning", css)
        stripped = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
        stripped = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', "", stripped)
        self.assertEqual(stripped.count("{"), stripped.count("}"), "Unbalanced braces in app.css")

    def test_ko_i18n_product_placeholders_and_en_singular_keys(self):
        ko_map = _extract_ko_map(KO_PATH.read_text(encoding="utf-8"))
        # EN_SINGULAR plural keys in core/i18n.js must all exist in ko.js.
        i18n_src = (JS_ROOT / "core" / "i18n.js").read_text(encoding="utf-8")
        m = re.search(r"EN_SINGULAR\s*=\s*\{(.*?)\};", i18n_src, re.DOTALL)
        self.assertIsNotNone(m)
        for km in re.finditer(r"(['\"])((?:\\.|(?!\1)[^\n])*)\1\s*:", m.group(1)):
            plural_key = _unescape_js(km.group(2))
            self.assertIn(plural_key, ko_map, f"Missing EN_SINGULAR key in ko.js: {plural_key!r}")
        self.assertIn("{n} changes per cycle", ko_map)

        # {product} placeholder restored in both entries.
        for key in (
            "Sign out of {product} on all of your devices?",
            "Continue to {product} or switch to another Google account.",
        ):
            self.assertIn(key, ko_map)
            self.assertIn("{product}", ko_map[key], f"Missing {{product}} placeholder in ko.js for {key!r}")

        # All new v2.10.1 strings translated with matching placeholders.
        new_keys = (
            "Settings unavailable",
            "Existing disabled models could not be loaded, so saving is disabled to avoid re-enabling hidden models.",
            "{email}: AI access denied via Caps API and dashboard sign-in blocked.",
            "{email}: AI access restored and dashboard sign-in unblocked.",
            "Bulk cap: {n} applied, {u} unknown",
            "Bulk action: {n} applied, {u} unknown",
            "Approve every Google account",
            "Any signed-in Google account will be able to access this dashboard as Viewer. Continue?",
            "Deleting",
        )
        ph_re = re.compile(r"\{[a-zA-Z0-9_]+\}")
        for key in new_keys:
            self.assertIn(key, ko_map, f"Missing new ko.js key: {key!r}")
            self.assertTrue(ko_map[key].strip(), f"Empty ko.js value for {key!r}")
            self.assertEqual(set(ph_re.findall(key)), set(ph_re.findall(ko_map[key])), f"Placeholder mismatch: {key!r}")


class FrontendDefectRegressionTest(unittest.TestCase):
    def _read(self, rel: str) -> str:
        return (JS_ROOT / rel).read_text(encoding="utf-8")

    def test_antigravity_def_f13_to_f16_and_p2(self):
        agy = self._read("pages/antigravity.js")
        # DEF-F-13: projCapsEd.el (never literal [object Object])
        self.assertIn("control: projCapsEd.el", agy)
        self.assertNotIn("control: projCapsEd }", agy)
        # DEF-F-14: onLimit / meteredServices preserved in editPersonCap
        self.assertIn("hasStoredFine", agy)
        self.assertIn("fineVal.onLimit", agy)
        self.assertIn("fineVal.meteredServices", agy)
        # DEF-F-15: banner actions: and field help:
        recent_block = agy.split("No usage in the current cap period yet", 1)[1][:600]
        self.assertIn("actions: h('div'", recent_block)
        self.assertNotIn("\n        action: h('div'", recent_block)
        svc_block = agy.split("Protected AI services", 1)[1][:200]
        self.assertIn("help: t(", svc_block)
        self.assertNotIn("hint: t(", svc_block)
        # DEF-F-16: currency mismatch guard and non-default currency option
        self.assertIn("spentInCapCcy = pCcy === pSpentCcy", agy)
        self.assertIn("spentInCapCurrency: isNum(p.spentInCapCurrency) ? p.spentInCapCurrency : null", agy)
        self.assertIn("currencyChoices = baseCurrencies.includes(ccyUpper)", agy)
        # P2: hidden timeIn skipped for wtu_cycle/rolling in editPolicy only
        edit_credit = agy.split("async function editCreditPolicy(", 1)[1].split("async function editPolicy(", 1)[0]
        self.assertNotIn("needsTime", edit_credit)
        edit_pol = agy.split("async function editPolicy(", 1)[1].split("function defaultCostLabel(", 1)[0]
        self.assertIn("state.period !== 'wtu_cycle'", edit_pol)
        # P2: stillBlocked Close footer and u.uid guard
        still_block = agy.split("stillTitle,", 1)[1][:1200]
        self.assertIn("u && u.uid && openUserDrawer", still_block)
        self.assertIn("footer: (el, dialog) =>", still_block)
        # P2: billingReportCard never prepends undefined
        self.assertIn("if (state.month && !months.includes(state.month)", agy)
        # P2: patiently wraps runEnforce and runEnableVertexLogging
        self.assertIn("patiently(api.post('/api/v1/governance/antigravity/enforce'", agy)
        self.assertIn("patiently(api.post('/api/v1/governance/antigravity/vertex-logging/enable'", agy)
        # P2: bulk toast separates resultUnknown
        self.assertIn("Bulk cap: {n} applied, {u} unknown", agy)
        self.assertIn("Bulk action: {n} applied, {u} unknown", agy)
        # Keep symbols required by test_frontend_i18n.py
        self.assertIn("openImportIamGroupModal", agy)
        self.assertIn("liveEnforcementPipelineStrip", agy)

    def test_shared_and_accounts_contracts(self):
        shared = self._read("pages/_shared.js")
        accounts = self._read("pages/_accounts.js")
        # DEF-F-17: email passed & clean toast wording
        self.assertIn("{ uid: d.user.uid, email, action }", shared)
        self.assertIn("AI access denied via Caps API and dashboard sign-in blocked.", shared)
        self.assertIn("AI access restored and dashboard sign-in unblocked.", shared)
        # P2 _shared.js
        self.assertIn("_SAFE_ORG_RE", shared)
        self.assertNotIn("signal: ctx && ctx.signal", shared.split("export function openCapsOnboardingModal(", 1)[1])
        self.assertIn("if (!container.isConnected) return;", shared)
        self.assertIn("if (!actHost.isConnected) return;", shared)
        self.assertIn("if (!modelHost.isConnected) return;", shared)
        # P2 _accounts.js
        self.assertIn("ON_LIMIT_LABELS[row.onLimit] || String(row.onLimit)", accounts)
        self.assertIn("showInlineWriteError", accounts)
        self.assertIn("rule.capScope ? { capScope: rule.capScope } : {}", accounts)
        self.assertIn("if (typed) setTimeout(() => typed.focus(), 30);", accounts)
        self.assertIn("export async function patiently(", accounts)

    def test_models_gateway_gemini_finops_main_contracts(self):
        models = self._read("pages/models.js")
        self.assertNotIn("api.get('/api/v1/settings').catch(() => null)", models)
        self.assertIn("settingsFailed", models)
        self.assertIn("if (settingsFailed || !Array.isArray(existingDisabled)) return;", models)

        gw = self._read("pages/gateway.js")
        self.assertNotIn("store.selectedProject", gw)
        self.assertIn("if (signal && signal.aborted) return Promise.reject(", gw)
        create_fn = gw.split("function openCreate(", 1)[1].split("function linkedController(", 1)[0]
        self.assertLess(create_fn.index("waitOperation(res.data.operation"), create_fn.index("created = true;"))
        del_fn = gw.split("async function deleteGateway(", 1)[1][:1000]
        self.assertIn("footer: (el, dialog) =>", del_fn)
        self.assertIn("linkedController(ctx.signal)", gw)

        gf = self._read("pages/gemini_features.js")
        self.assertIn("function reconcilePending(", gf)
        self.assertIn("if (row && row.lockedOn) return;", gf)
        self.assertIn("if (closed || !m.dialog.isConnected)", gf)

        gd = self._read("pages/gemini_devtools.js")
        paint_models = gd.split("function paintModels(", 1)[1].split("function paintModelMatrix(", 1)[0]
        self.assertNotIn("c.models.allowedModels", paint_models)
        self.assertNotIn("bodyRows", paint_models)
        paint_mat = gd.split("function paintModelMatrix(", 1)[1].split("function scopeHeader(", 1)[0]
        self.assertLess(paint_mat.index("if (state.filter.mixedOnly && !mixed) return;"), paint_mat.index("fm-group"))

        finops = self._read("pages/finops.js")
        self.assertNotIn("let selectedProject = 'all';", finops)
        self.assertIn("let selectedProject = null;", finops)

        dom = self._read("core/dom.js")
        self.assertIn("c.csv ? c.csv(row) : (c.value ? c.value(row) : row[c.key])", dom)

        main_js = self._read("main.js")
        self.assertIn("dialog.modal[open]", main_js)
        self.assertNotIn("shell.modelBtn", main_js)
        self.assertNotIn("renderModelButton", main_js)
        self.assertNotIn("openModelMenu", main_js)

    def test_settings_chargeback_wtu_analyst_users_and_misc_contracts(self):
        settings = self._read("pages/settings.js")
        num_err = settings.split("function numberError(", 1)[1].split("function listError(", 1)[0]
        self.assertNotIn("if (f.range)", num_err)
        self.assertIn("await view(ctx, panel, data, editable);", settings)
        self.assertIn("Approve every Google account", settings)
        drawer_fn = settings.split("export function openAccessDrawer(", 1)[1].split("function about(", 1)[0]
        self.assertIn("if (changed && !notified && onChanged)", drawer_fn)

        cb = self._read("pages/chargeback.js")
        self.assertIn("refreshSeq", cb)
        self.assertIn("button({ label: t('Cancel'), onClick: closeEditor })", cb)
        m = re.search(r"const PROJECT_ID_RE = /(.*?)/;", cb)
        self.assertIsNotNone(m)
        rx = re.compile(m.group(1))
        self.assertTrue(rx.match("my-project-123"))
        self.assertTrue(rx.match("example.com:my-project-123"))
        self.assertFalse(rx.match("UPPER_CASE"))

        wtu = self._read("pages/wtu.js")
        self.assertIn("untilText(pol.nextReset, refTime)", wtu)
        self.assertIn("params.refresh = '1';", wtu)
        self.assertIn("params.fresh = '1';", wtu)
        self.assertIn("KPI_TONE", wtu)
        self.assertIn("lookupSeq", wtu)
        self.assertIn("setBusy(lookupBtn", wtu)

        analyst = self._read("pages/analyst.js")
        self.assertIn("new AbortController()", analyst)
        self.assertIn("Number.isFinite(n)", analyst)
        self.assertIn(".filter((m) => !m.pending && !m.error)", analyst)
        self.assertIn("resetConversation", analyst)

        users = self._read("pages/users.js")
        self.assertIn("normEmail", users)
        self.assertIn("u && u.uid && !isAgentIdentity(u.email) && openUserDrawer", users)
        self.assertIn("identityCell(u ? { ...u, ...accountFlags(u) } : r)", users)

        for rel in ("pages/agent.js", "pages/deployments.js"):
            self.assertNotIn("errors || 0", self._read(rel))
        agent = self._read("pages/agent.js")
        self.assertIn("r.traceId ? String(r.traceId).slice(0, 16) : DASH", agent)
        self.assertIn("Array.isArray(tr && tr.spans)", agent)
        self.assertIn("drawer.dialog.addEventListener('close', () => ac.abort()", agent)

        armor = self._read("pages/armor.js")
        self.assertIn("unavailable: !d.trend", armor)
        self.assertIn("eventsAc", armor)

        overview = self._read("pages/overview.js")
        self.assertIn("statusKnown", overview)
        self.assertIn("pcKnown", overview)
        self.assertIn("String(only.key || '').toLowerCase()", overview)

    def test_runtime_esm_import_and_behavior_in_gjs(self):
        gjs = shutil.which("gjs")
        if not gjs:
            self.skipTest("gjs not available")
        js_root = str(JS_ROOT.resolve())
        script = r"""
class FakeNode {}
globalThis.Node = FakeNode;
class FakeDOMException extends Error { constructor(msg, name = 'Error') { super(msg); this.name = name; } }
if (typeof globalThis.DOMException === 'undefined') globalThis.DOMException = FakeDOMException;
class FakeAbortSignal {
  constructor() { this.aborted = false; this._ls = []; }
  addEventListener(t, fn) { if (t === 'abort') this._ls.push(fn); }
  removeEventListener(t, fn) { this._ls = this._ls.filter((x) => x !== fn); }
  _fire() { if (this.aborted) return; this.aborted = true; this._ls.splice(0).forEach((fn) => fn()); }
}
if (typeof globalThis.AbortController === 'undefined') {
  globalThis.AbortController = class AbortController {
    constructor() { this.signal = new FakeAbortSignal(); }
    abort() { this.signal._fire(); }
  };
}
if (typeof globalThis.URLSearchParams === 'undefined') {
  globalThis.URLSearchParams = class URLSearchParams extends Map {
    constructor() { super(); }
  };
}
if (typeof globalThis.URL === 'undefined') {
  globalThis.URL = class URL {
    constructor(p, b = '') {
      const full = String(p).startsWith('http') ? String(p) : `${String(b).replace(/\/$/, '')}${p}`;
      const m = /^(https?:\/\/[^/?#]+)([^?#]*)/.exec(full) || [];
      this.origin = m[1] || ''; this.pathname = m[2] || '/';
      this.protocol = full.startsWith('https:') ? 'https:' : 'http:';
      this.hostname = this.origin.replace(/^https?:\/\//, '').split(':')[0];
      this.username = ''; this.password = '';
      this.searchParams = new Map();
    }
    toString() { return this.origin + this.pathname; }
  };
}
function makeEl(tag, ns) {
  const listeners = new Map();
  const el = Object.assign(new FakeNode(), {
    tagName: String(tag || 'div').toUpperCase(), ns, attrs: {}, children: [], dataset: {},
    style: { _m: {}, setProperty(k, v) { this._m[k] = String(v); }, removeProperty(k) { delete this._m[k]; } },
    classList: { _s: new Set(), add(...a) { a.forEach((x) => this._s.add(x)); }, remove(...a) { a.forEach((x) => this._s.delete(x)); }, toggle(x, f) { if (f === undefined) { if (this._s.has(x)) this._s.delete(x); else this._s.add(x); } else if (f) this._s.add(x); else this._s.delete(x); }, contains(x) { return this._s.has(x); } },
    textContent: '', isConnected: true, hidden: false, disabled: false, value: '', scrollWidth: 100, clientWidth: 100, scrollLeft: 0, offsetWidth: 40,
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k); },
    removeAttribute(k) { delete this.attrs[k]; },
    append(...xs) { xs.forEach((x) => { if (x != null) this.children.push(x); }); },
    prepend(...xs) { this.children.unshift(...xs.filter((x) => x != null)); },
    appendChild(x) { this.children.push(x); return x; },
    replaceChildren(...xs) { this.children = xs.filter((x) => x != null); },
    remove() { this.isConnected = false; },
    focus() {},
    closest() { return null; },
    addEventListener(t, fn) { (listeners.get(t) || listeners.set(t, []).get(t)).push(fn); },
    dispatch(t, ev = {}) { (listeners.get(t) || []).forEach((fn) => fn({ target: this, currentTarget: this, preventDefault() {}, stopPropagation() {}, ...ev })); },
    querySelector() { return null; },
    querySelectorAll() { return []; },
  });
  Object.defineProperty(el, 'firstChild', { get() { return this.children[0] || null; } });
  return el;
}
globalThis.HTMLDialogElement = class HTMLDialogElement {};
globalThis.HTMLDialogElement.prototype.close = function close() {};
globalThis.CustomEvent = class CustomEvent { constructor(t, init = {}) { this.type = t; this.detail = init.detail; } };
Object.assign(globalThis.window || (globalThis.window = {}), {
  location: { origin: 'http://127.0.0.1:8080', hash: '#/overview', pathname: '/' },
  history: { replaceState() {}, pushState() {} },
  navigator: { platform: 'Linux', userAgent: 'gjs' },
  matchMedia: () => ({ matches: true }),
  addEventListener() {},
  dispatchEvent() {},
});
globalThis.navigator = globalThis.window.navigator;
globalThis.localStorage = { _m: new Map(), getItem(k) { return this._m.has(k) ? this._m.get(k) : null; }, setItem(k, v) { this._m.set(k, String(v)); }, removeItem(k) { this._m.delete(k); } };
globalThis.sessionStorage = { _m: new Map(), getItem(k) { return this._m.has(k) ? this._m.get(k) : null; }, setItem(k, v) { this._m.set(k, String(v)); }, removeItem(k) { this._m.delete(k); } };
globalThis.document = {
  documentElement: makeEl('html'),
  body: makeEl('body'),
  createElement: (t) => makeEl(t),
  createElementNS: (ns, t) => makeEl(t, ns),
  createTextNode: (t) => Object.assign(new FakeNode(), { textContent: String(t) }),
  querySelector: () => null,
  querySelectorAll: () => [],
  getElementById: () => makeEl('div'),
  addEventListener() {},
  title: '',
};
globalThis.requestAnimationFrame = () => 0;
globalThis.setTimeout = () => 0;
globalThis.clearTimeout = () => {};
globalThis.fetch = () => Promise.resolve({ ok: true, status: 200, json: async () => ({ data: {} }) });

const assert = (cond, msg) => { if (!cond) throw new Error('ASSERT FAILED: ' + msg); };
const textOf = (el) => (!el ? '' : (typeof el === 'string' ? el : (el.textContent || '') + (el.children || []).map(textOf).join(' ')));

// 1. Parse/import-check all modified ESM modules.
const mods = [
  'core/dom.js', 'core/components.js', 'i18n/ko.js', 'main.js',
  'pages/_accounts.js', 'pages/_shared.js', 'pages/agent.js', 'pages/analyst.js',
  'pages/antigravity.js', 'pages/armor.js', 'pages/chargeback.js', 'pages/deployments.js',
  'pages/finops.js', 'pages/gateway.js', 'pages/gemini_devtools.js', 'pages/gemini_features.js',
  'pages/models.js', 'pages/overview.js', 'pages/settings.js', 'pages/users.js', 'pages/wtu.js',
];
const loaded = {};
for (const m of mods) {
  loaded[m] = await import('file://' + JS_ROOT + '/' + m);
}

// 2. toCsv falls back to c.value(row) and prefers c.csv(row)
const { toCsv } = loaded['core/dom.js'];
const csv = toCsv(
  [
    { key: 'a', label: 'A' },
    { key: 'b', label: 'B', value: (r) => r.nested.x },
    { key: 'c', label: 'C', value: () => 'ignored', csv: () => 'explicit' },
    { key: 'd', label: 'D', value: () => '=CMD()' },
  ],
  [{ a: '1', nested: { x: 42 } }],
);
assert(csv === "A,B,C,D\r\n1,42,explicit,'=CMD()", 'toCsv mismatch: ' + JSON.stringify(csv));

// 3. progress clamps aria-valuenow to [0, 100]
const { progress, kpi, dataTable } = loaded['core/components.js'];
assert(progress(-0.5).getAttribute('aria-valuenow') === '0', 'progress negative clamp');
assert(progress(1.8).getAttribute('aria-valuenow') === '100', 'progress >1 clamp');
assert(progress(NaN).getAttribute('aria-valuenow') === '0', 'progress NaN clamp');
assert(progress(0.456).getAttribute('aria-valuenow') === '46', 'progress normal');

// 4. disabled kpi does not invoke onClick
let clicks = 0;
const dk = kpi({ label: 'Prompts', value: '10', disabled: true, onClick: () => { clicks += 1; } });
dk.dispatch('click');
dk.dispatch('keydown', { key: 'Enter' });
assert(clicks === 0, 'disabled kpi must not fire onClick');
assert(!dk.hasAttribute('tabindex') && !dk.hasAttribute('role'), 'disabled kpi must not be interactive');
const ek = kpi({ label: 'Prompts', value: '10', onClick: () => { clicks += 1; } });
ek.dispatch('click');
assert(clicks === 1, 'enabled kpi must fire onClick');

// 5. dataTable.setRows resets unavailable state and accepts null
const tbl = dataTable({ columns: [{ key: 'k', label: 'K' }], rows: null, emptyText: 'EMPTY_NOW', unavailableText: 'UNAVAIL_NOW', searchable: false });
assert(textOf(tbl).includes('UNAVAIL_NOW'), 'initial null rows must show unavailableText');
tbl.setRows([]);
assert(textOf(tbl).includes('EMPTY_NOW') && !textOf(tbl).includes('UNAVAIL_NOW'), 'setRows([]) must clear unavailable');
tbl.setRows(null);
assert(textOf(tbl).includes('UNAVAIL_NOW'), 'setRows(null) must restore unavailable without throwing');

// 6. identityBadges handles unknown onLimit safely
const { identityBadges } = loaded['pages/_accounts.js'];
const badges = identityBadges({ email: 'sa@demo.iam.gserviceaccount.com', principalType: 'service_account', onLimit: 'future_mode' });
assert(badges.some((b) => textOf(b).includes('future_mode')), 'unknown onLimit fallback missing');

// 7. wtu timezone helpers survive invalid TZ without throwing
const wtu = loaded['pages/wtu.js'];
assert(wtu.wallTimeToIso('2026-12-22T10:30', 'Invalid/Zone_XYZ') === '2026-12-22T10:30:00Z', 'invalid TZ wallTimeToIso');
assert(wtu.isoToWallTime('2026-12-22T10:30:00Z', 'Invalid/Zone_XYZ') === '2026-12-22T10:30', 'invalid TZ isoToWallTime');
assert(wtu.untilText('2026-12-23T12:30:00Z', '2026-12-22T10:30:00Z') === 'in 1d 2h', 'untilText with refTime');

print('GJS_V2101_OK');
""".replace("JS_ROOT", json.dumps(js_root))
        with tempfile.TemporaryDirectory() as td:
            mjs = os.path.join(td, "v2101.mjs")
            with open(mjs, "w", encoding="utf-8") as fh:
                fh.write(script)
            proc = subprocess.run([gjs, "-m", mjs], text=True, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, f"gjs failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("GJS_V2101_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
