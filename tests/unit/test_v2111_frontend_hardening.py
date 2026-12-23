"""v2.11.1 frontend hardening: P1/P2 audit fixes, zero-dingbat i18n, and gjs runtime checks."""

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
KO_PATH = JS_ROOT / "i18n" / "ko.js"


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


class V2111FrontendContractsTest(unittest.TestCase):
    def _read(self, rel: str) -> str:
        return (JS_ROOT / rel).read_text(encoding="utf-8")

    def test_zero_emojis_or_dingbats_including_u2713_in_web(self):
        rx = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        hits = []
        for path in sorted(WEB_ROOT.rglob("*")):
            if not path.is_file() or path.suffix not in {".js", ".css", ".html"}:
                continue
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{path.relative_to(REPO_ROOT)}:{lineno}")
        self.assertEqual(hits, [], f"Emoji or dingbat found in src/web: {hits}")

    def test_ko_all_placeholders_match_and_f_p2_05_keys_present(self):
        ko_map = _extract_ko_map(KO_PATH.read_text(encoding="utf-8"))
        ph_re = re.compile(r"\{[a-zA-Z0-9_]+\}")
        mismatches = []
        for en, ko in ko_map.items():
            if set(ph_re.findall(en)) != set(ph_re.findall(ko)):
                mismatches.append((en, ko))
        self.assertEqual(mismatches, [], f"Placeholder mismatches in ko.js: {mismatches[:10]}")

        required = (
            "The Caps API policy changed while syncing the time zone. Reload and try again.",
            "Parameter 'status' must be open, approved, rejected, cancelled or all.",
            "The request filter is too long.",
            "Field 'id' must be the id of a cap increase request.",
            "Field 'idempotencyKey' must be 8 to 64 letters, digits, - or _.",
            "The server did not answer in time.",
            "Policy changed during sync",
            "Any signed-in Google account will be able to access this dashboard as {role}. Continue?",
            "Configured, not reachable (check Data source health in the top bar)",
            "Enter a 6-digit hex color such as #2563EB.",
            "Enter an https URL or a /assets/ path, or leave it empty.",
            "{n} applied, {u} unknown result",
            "{n} decisions have an unknown result; reload and check before retrying",
        )
        for key in required:
            self.assertIn(key, ko_map, f"Missing ko.js translation: {key!r}")
            self.assertTrue(ko_map[key].strip(), f"Empty ko.js translation: {key!r}")

    def test_f_p1_01_project_drilldown_and_pills_use_spent_currency(self):
        agy = self._read("pages/antigravity.js")
        self.assertIn("openProjectDrilldownModal(ctx, p, pCcy, s, activeRng, singleProject, pSpentCcy)", agy)
        self.assertIn("compactModelPills(drill.topModels, pBreakdownCcy, 3)", agy)
        fn = agy.split("function openProjectDrilldownModal(", 1)[1].split("\nfunction projectCapActionChip(", 1)[0]
        self.assertIn("fmt.currency(shownSpent, shownSpentCur)", fn)
        self.assertIn("fmt.currency(p.amount, capCur)", fn)
        self.assertIn("drillModelBarsList(topModels, breakdownCur,", fn)
        self.assertIn("compactModelPills(gu.models, breakdownCur, 3)", fn)
        self.assertIn("noIdentityNote(p, breakdownCur)", fn)
        self.assertIn("modelCostCell(u.models, breakdownCur)", fn)
        self.assertIn("projectAccountsNote(p, spentCur, users)", fn)
        # BUG-2: never divide cross-currency spent by cap amount when utilizationPct is null
        norm_fn = agy.split("function normalizeProjectCapItem(", 1)[1].split("\nfunction resolveProjectDrilldown(", 1)[0]
        self.assertIn("const sameCcy = capCcyNorm === spentCcyNorm;", norm_fn)
        self.assertIn("hasCap && amount > 0 && sameCcy ? (spent / amount) * 100 : null", norm_fn)
        # BUG-4: non-admin viewers do not call admin-only audit-log / telemetry routing & discover
        self.assertIn("append(auditHost, [emptyState({", agy)
        self.assertIn("Only administrators can view the administrative audit log.", agy)
        tel = self._read("pages/telemetry.js")
        self.assertIn("const routingTask = !admin ? Promise.resolve()", tel)
        self.assertIn("const discoveryTask = !admin ? Promise.resolve()", tel)

    def test_f_p1_02_apply_boot_patch_preserves_content(self):
        main_js = self._read("main.js")
        fn = main_js.split("function applyBootPatch(", 1)[1].split("\nexport function reloadBootstrap(", 1)[0]
        self.assertIn("if (!shell.main || !shell.content || !shell.topbar || !shell.sidebar)", fn)
        self.assertIn("renderWorkspaceChip();", fn)
        self.assertIn("renderNav();", fn)
        self.assertIn("renderBanners();", fn)
        self.assertIn("updateHealthButton();", fn)
        self.assertIn("shell.avatarBtn", fn)
        # F-P2-05: timezone sync handles policy_revision_mismatch
        self.assertIn("err.details.code === 'policy_revision_mismatch'", main_js)

    def test_f_p1_03_and_f_p2_15_finops_contracts(self):
        fin = self._read("pages/finops.js")
        self.assertIn("return renderPage(ctx, body, d, effectiveProject);", fin)
        self.assertIn("spikeBlock(sp, ccy, spikeProject, ctx.signal)", fin)
        self.assertNotIn("project: selectedProject,", fin)
        self.assertNotIn("store.currency = ccy;", fin)
        self.assertIn("fetcher: () => fetchRange(ctx, '/api/v1/finops/summary', queryArgs)", fin)
        self.assertIn("actions: isAdmin() ? h('div', { class: 'row wrap' },", fin)
        self.assertIn("const activeHighlight = store.granularity === 'day' ? highlight : [];", fin)

    def test_f_p1_04_data_null_guards(self):
        shared = self._read("pages/_shared.js")
        self.assertIn("return render(body, safeRes.data || {}, safeRes.meta);", shared)
        tel = self._read("pages/telemetry.js")
        self.assertIn("const d = (res && res.data) || {};", tel)
        self.assertIn("const k = (d && d.kpis) || {};", tel)

    def test_f_p1_05_api_timeouts_configured(self):
        api_js = self._read("core/api.js")
        self.assertIn("const READ_TIMEOUT_MS = 60_000;", api_js)
        self.assertIn("const WRITE_TIMEOUT_MS = 210_000;", api_js)
        self.assertIn("AbortSignal.any", api_js)
        self.assertIn("clearTimeout(timer)", api_js)
        self.assertIn("mutating ? NO_ANSWER : 'The server did not answer in time.'", api_js)

    def test_f_p2_04_no_raw_inline_error_text_in_22_sites(self):
        for rel in (
            "pages/antigravity.js",
            "pages/chargeback.js",
            "pages/gateway.js",
            "pages/settings.js",
            "pages/telemetry.js",
        ):
            src = self._read(rel)
            self.assertIn("showInlineWriteError", src, f"{rel} must import/use showInlineWriteError")
            raw_hits = re.findall(r"\b(?:err|errEl|formErr|fieldErr)\.textContent\s*=\s*errorText\(", src)
            self.assertEqual(raw_hits, [], f"Raw inline errorText assignment left in {rel}: {raw_hits}")

    def test_f_p2_06_scoped_reload_abortable_timers_and_rerender_guard(self):
        agy = self._read("pages/antigravity.js")
        rerender_fn = agy.split("function rerenderFresh(", 1)[1].split("\n}", 1)[0]
        self.assertIn("ctx.signal.aborted", rerender_fn)
        self.assertIn("function scheduleAbortable(", agy)
        for fn_name in ("billingReportCard", "enforcementStatusCard", "groupsSection", "projectCapsTabSection"):
            self.assertIn(f"function {fn_name}(", agy)
            body = agy.split(f"function {fn_name}(", 1)[1].split("\n}\n", 1)[0]
            self.assertIn("createScopedReloadSignal(ctx.signal)", body, f"{fn_name} must use createScopedReloadSignal")
        # F-P2-02 & double toast fix
        self.assertIn("blocksAccounts(pending.preview)", agy)
        self.assertIn("pending && pending.preview && pending.preview.token", agy)
        # F-P2-09
        self.assertIn("!s.users.length && !accountsList.length && noCurrentActivity", agy)
        budget_fn = agy.split("const budgetCell = (u) => {", 1)[1].split("\n  };", 1)[0]
        self.assertIn("if (u.protected) return label;", budget_fn)
        self.assertIn("if (isAccount(u)) editAccountCap(", budget_fn)
        # F-P2-10
        self.assertIn("Array.isArray(c.attachments) ? names.length : c.attachments", agy)
        # F-P2-15 domain-scoped wtuAnchor regex
        self.assertIn("example.com", "example.com")  # sanity
        m = re.search(r"state\.wtuAnchor && !/(.*?)/\.test\(state\.wtuAnchor\)", agy)
        self.assertIsNotNone(m)
        rx = re.compile(m.group(1))
        self.assertTrue(rx.match("my-project-123"))
        self.assertTrue(rx.match("example.com:my-project-123"))
        self.assertFalse(rx.match("BAD_PROJECT"))

    def test_f_p2_08_login_csrf_and_error_text(self):
        login = self._read("login.js")
        self.assertIn("import { errorText } from './core/messages.js';", login)
        self.assertIn("setCsrfToken(nextCsrf)", login)
        self.assertNotIn("t(err.message)", login)

    def test_f_p2_11_widgets_css_escape(self):
        w = self._read("core/widgets.js")
        self.assertIn("CSS.escape", w)
        self.assertNotIn('[data-id="${id}"]', w)

    def test_f_p2_14_and_15_misc_contracts(self):
        settings = self._read("pages/settings.js")
        self.assertIn("['wtu_cycle', 'With GE weekly quota reset']", settings)
        self.assertIn("safeImageUrl(v)", settings)
        self.assertIn("/^#[0-9A-Fa-f]{6}$/", settings)
        self.assertIn("/^([01]\\d|2[0-3]):[0-5]\\d$/", settings)
        self.assertIn("as {role}. Continue?", settings)
        self.assertNotIn("see the Health page", settings)

        shared = self._read("pages/_shared.js")
        self.assertIn("[OK] $P done", shared)
        self.assertNotIn("권한 부여", shared.split("function _buildDynamicProjectsCommand(", 1)[1][:1500])
        acct_fn = shared.split("function accountActions(", 1)[1].split("\nfunction accountNote(", 1)[0]
        self.assertIn("metered,", acct_fn)

        cb = self._read("pages/chargeback.js")
        self.assertNotIn("disabled: !units.length", cb)
        self.assertIn("spendCapsBanner.hidden =", cb)
        self.assertIn("if (!ctx.signal.aborted) ctx.rerender();", cb)
        self.assertIn("const seen = new Set();", cb.split("const ordered = () => {", 1)[1][:700])

        tel = self._read("pages/telemetry.js")
        self.assertIn("runEstimate.cancel", tel)
        self.assertIn("const busyRoutes = new Set();", tel)
        self.assertIn("input.setAttribute('aria-checked', !v ? 'true' : 'false')", tel)
        self.assertIn("discoverAc.abort()", tel)

        gw = self._read("pages/gateway.js")
        logs_fn = gw.split("function logsUrl(", 1)[1].split("\n}", 1)[0]
        self.assertIn(".replace(/\"/g, '\\\\\"')", logs_fn)

        gd = self._read("pages/gemini_devtools.js")
        self.assertIn("filteredModelConfigs(state)", gd)
        self.assertIn("filteredSettingRows(state, configs)", gd)

        wtu = self._read("pages/wtu.js")
        self.assertIn("if (asOf) params.as_of = asOf;", wtu)
        self.assertIn("pc.limit.cost_cap === 0 ? t('No limit')", wtu)
        self.assertIn("LICENSE_TIER_LABELS[p.license_tier]", wtu)

        gem = self._read("pages/gemini.js")
        self.assertEqual(gem.count("if (ctx.signal && ctx.signal.aborted) return null;"), 2)

        reg = self._read("pages/registry.js")
        self.assertIn("onRowClick: (r) => r.uid && !isAgentIdentity(r.email) && openUserDrawer(r.uid", reg)

        nlm = self._read("pages/notebooklm.js")
        self.assertIn("!isAgentIdentity(r.email)", nlm)

        models = self._read("pages/models.js")
        self.assertIn("key: 'logs'", models)
        self.assertIn("if (chartHost.isConnected) drawChart();", models)

    def test_runtime_behavior_in_gjs(self):
        gjs = shutil.which("gjs")
        if not gjs:
            self.skipTest("gjs not available")
        js_root = str(JS_ROOT.resolve())
        script = r"""
class FakeNode {}
globalThis.Node = FakeNode;
class FakeDOMException extends Error { constructor(msg, name = 'Error') { super(msg); this.name = name; } }
globalThis.DOMException = FakeDOMException;

class FakeAbortSignal {
  constructor() { this.aborted = false; this._ls = []; }
  addEventListener(t, fn) { if (t === 'abort') this._ls.push(fn); }
  removeEventListener(t, fn) { this._ls = this._ls.filter((x) => x !== fn); }
  _fire() { if (this.aborted) return; this.aborted = true; this._ls.splice(0).forEach((fn) => fn()); }
}
globalThis.AbortSignal = FakeAbortSignal;
globalThis.AbortController = class AbortController {
  constructor() { this.signal = new FakeAbortSignal(); }
  abort() { this.signal._fire(); }
};
if (typeof globalThis.URLSearchParams === 'undefined') {
  globalThis.URLSearchParams = class URLSearchParams extends Map { constructor() { super(); } };
}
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
  toString() {
    const qs = [...this.searchParams.entries()].map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
    return this.origin + this.pathname + (qs ? `?${qs}` : '');
  }
};
globalThis.ResizeObserver = class ResizeObserver {
  constructor(cb) { this.cb = cb; this.disconnected = false; }
  observe() {}
  disconnect() { this.disconnected = true; }
};

function makeEl(tag, ns) {
  const listeners = new Map();
  const el = Object.assign(new FakeNode(), {
    tagName: String(tag || 'div').toUpperCase(), ns, attrs: {}, children: [], dataset: {}, className: '',
    style: { _m: {}, setProperty(k, v) { this._m[k] = String(v); }, removeProperty(k) { delete this._m[k]; } },
    classList: {
      _s: new Set(),
      add(...a) { a.forEach((x) => this._s.add(x)); },
      remove(...a) { a.forEach((x) => this._s.delete(x)); },
      toggle(x, f) { if (f === undefined) { if (this._s.has(x)) this._s.delete(x); else this._s.add(x); } else if (f) this._s.add(x); else this._s.delete(x); },
      contains(x) { return this._s.has(x); },
    },
    textContent: '', isConnected: true, hidden: false, disabled: false, value: '',
    scrollWidth: 100, clientWidth: 400, scrollLeft: 0, offsetWidth: 40, offsetHeight: 20,
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'class') this.className = String(v); },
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
    getBoundingClientRect() { return { left: 0, top: 0, width: 400, height: 200, bottom: 200, right: 400 }; },
    addEventListener(t, fn) { (listeners.get(t) || listeners.set(t, []).get(t)).push(fn); },
    dispatch(t, ev = {}) {
      let prevented = false;
      const e = { target: this, currentTarget: this, preventDefault() { prevented = true; }, stopPropagation() {}, ...ev };
      (listeners.get(t) || []).forEach((fn) => fn(e));
      return prevented;
    },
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
  location: { origin: 'http://127.0.0.1:8080', hash: '#/overview', pathname: '/', search: '' },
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
  contains: () => false,
  title: '',
};

let rafSeq = 0;
const cancelledRafs = [];
globalThis.requestAnimationFrame = () => ++rafSeq;
globalThis.cancelAnimationFrame = (id) => { cancelledRafs.push(id); };

let timerSeq = 0;
const timers = new Map();
const clearedTimers = new Set();
globalThis.setTimeout = (fn, ms) => {
  const id = ++timerSeq;
  timers.set(id, { fn, ms });
  return id;
};
globalThis.clearTimeout = (id) => {
  timers.delete(id);
  clearedTimers.add(id);
};
const fireAllTimers = () => {
  for (const [id, entry] of [...timers.entries()]) {
    timers.delete(id);
    entry.fn();
  }
};

let lastFetchUrl = null;
let lastFetchInit = null;
let fetchImpl = async () => ({ ok: true, status: 200, json: async () => ({ data: {} }) });
globalThis.fetch = (url, init) => { lastFetchUrl = url; lastFetchInit = init; return fetchImpl(url, init); };

const assert = (cond, msg) => { if (!cond) throw new Error('ASSERT FAILED: ' + msg); };
const findAll = (el, pred, acc = []) => {
  if (!el || typeof el !== 'object') return acc;
  if (pred(el)) acc.push(el);
  (el.children || []).forEach((c) => findAll(c, pred, acc));
  return acc;
};
const textOf = (el) => (!el ? '' : (typeof el === 'string' ? el : (el.textContent || '') + (el.children || []).map(textOf).join(' ')));

// 1. Parse/import all modified & newly touched ESM modules (plus login, telemetry, gemini, registry, notebooklm, _cap_requests).
const mods = [
  'core/api.js', 'core/charts.js', 'core/dom.js', 'core/format.js', 'core/widgets.js',
  'i18n/ko.js', 'login.js', 'main.js',
  'pages/_accounts.js', 'pages/_cap_requests.js', 'pages/_shared.js',
  'pages/antigravity.js', 'pages/chargeback.js', 'pages/finops.js', 'pages/gateway.js',
  'pages/gemini.js', 'pages/gemini_devtools.js', 'pages/models.js', 'pages/notebooklm.js',
  'pages/registry.js', 'pages/settings.js', 'pages/telemetry.js', 'pages/users.js', 'pages/wtu.js',
];
const loaded = {};
for (const m of mods) {
  loaded[m] = await import('file://' + JS_ROOT + '/' + m);
}

// 2. F-P1-05: api.js timeout behavior (POST -> NO_ANSWER, GET -> timeout error, timer cleared, caller abort preserved).
const { api, ApiError, isAbort } = loaded['core/api.js'];
fetchImpl = (url, init) => new Promise((resolve, reject) => {
  init.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
});
const postPromise = api.post('/api/v1/test', { x: 1 }, { timeoutMs: 25 });
assert(timers.size > 0, 'POST must register timeout timer');
const postTimerId = [...timers.keys()].pop();
assert(timers.get(postTimerId).ms === 25, 'timeoutMs forwarded');
fireAllTimers();
let postErr = null;
try { await postPromise; } catch (e) { postErr = e; }
assert(postErr instanceof ApiError && postErr.status === 0 && postErr.code === 'network', 'POST timeout must be ApiError(0, network)');
assert(postErr.message.includes('not known whether the change was saved'), 'POST timeout must use NO_ANSWER');
assert(clearedTimers.has(postTimerId), 'POST timeout timer must be cleared in finally');

const callerAc = new AbortController();
const getPromise = api.get('/api/v1/test', null, { signal: callerAc.signal });
const getTimerId = [...timers.keys()].pop();
assert(timers.get(getTimerId).ms === 60000, 'GET default timeout must be 60_000');
callerAc.abort();
let getErr = null;
try { await getPromise; } catch (e) { getErr = e; }
assert(isAbort(getErr), 'caller abort must remain AbortError');
assert(clearedTimers.has(getTimerId), 'GET timeout timer must be cleared on caller abort');

// 3. F-P1-04 & F-P2-07: pageFlow handles data: null; fetchRange attaches refresh=1&fresh=1 when ctx.refresh=true.
const { pageFlow, fetchRange } = loaded['pages/_shared.js'];
let renderedData = 'unset';
await pageFlow(
  { root: makeEl('div'), signal: new AbortController().signal, rerender() {} },
  { header: makeEl('div'), fetcher: async () => ({ data: null, meta: { warnings: [] } }), render: (body, d) => { renderedData = d; } },
);
assert(renderedData && typeof renderedData === 'object' && Object.keys(renderedData).length === 0, 'pageFlow must coalesce data:null to {}');

fetchImpl = async () => ({ ok: true, status: 200, json: async () => ({ data: {} }) });
await fetchRange({ refresh: true, signal: new AbortController().signal }, '/api/v1/models/summary');
assert(lastFetchUrl.includes('refresh=1') && lastFetchUrl.includes('fresh=1'), 'fetchRange must attach refresh=1&fresh=1: ' + lastFetchUrl);
await fetchRange({ refresh: false, signal: new AbortController().signal }, '/api/v1/models/summary');
assert(!lastFetchUrl.includes('refresh=1') && !lastFetchUrl.includes('fresh=1'), 'fetchRange must omit refresh when false: ' + lastFetchUrl);

// 4. F-P2-02, F-P2-03, F-P2-04: blocksAccounts, badge classes, showInlineWriteError.
const { blocksAccounts, identityBadges, showInlineWriteError } = loaded['pages/_accounts.js'];
assert(blocksAccounts(null) === false, 'blocksAccounts(null)');
assert(blocksAccounts({ counts: { suspend: { service_account: 1 } } }) === true, 'blocksAccounts counts');
assert(blocksAccounts({ wouldExtend: [{ email: 'a@p.iam.gserviceaccount.com' }] }) === true, 'blocksAccounts wouldExtend');
assert(blocksAccounts({ pending: [{ email: 'b@p.iam.gserviceaccount.com' }] }) === true, 'blocksAccounts pending');
assert(blocksAccounts({ confirmation: { service_accounts: [] } }) === true, 'blocksAccounts confirmation');
assert(blocksAccounts({ counts: { suspend: { user: 2 } } }) === false, 'blocksAccounts users only');

const saBadges = identityBadges({ email: 'sa@p.iam.gserviceaccount.com', protected: true, unmeteredRequests: { total: 3 } });
assert(saBadges.some((b) => b.className.includes('badge-warning')), 'incomplete badge must use badge-warning');
assert(saBadges.some((b) => b.className.includes('badge-neutral')), 'protected badge must use badge-neutral');

const errEl = makeEl('div');
showInlineWriteError(errEl, new ApiError(0, 'network', 'timeout'));
assert(errEl.className === 'field-warning', 'unknown result must set field-warning');
showInlineWriteError(errEl, new ApiError(400, 'bad_request', 'nope'));
assert(errEl.className === 'field-error', 'known failure must set field-error');

// 5. F-P2-10: externalChangeBanner with attachments: [] shows 0, not em-dash.
const { externalChangeBanner } = loaded['pages/antigravity.js'];
const eb = externalChangeBanner({ people: 2, attachments: [], firstSeenAt: '2026-12-20T00:00:00Z', lastSeenAt: '2026-12-21T00:00:00Z' });
assert(textOf(eb).includes('0 attachment points'), 'empty attachments must render 0: ' + textOf(eb));

// 6. F-P2-12: _cap_requests requestColumns handles requested: null.
const { requestColumns } = loaded['pages/_cap_requests.js'];
const reqCol = requestColumns(() => {}).find((c) => c.key === 'requested');
const reqCell = reqCol.render({ requested: null, current: null, currency: 'USD' });
assert(reqCell != null, 'requestColumns must not throw on requested: null');

// 7. F-P2-13: charts.js destroy cancels raf, all-zero series renders SVG, lineChart draws highlight markers, hbarList has role=button + Space.
const { lineChart, hbarList } = loaded['core/charts.js'];
const host = makeEl('div');
const ch = lineChart(host, {
  buckets: ['2026-12-01', '2026-12-02', '2026-12-03'],
  series: [{ key: 'cost', name: 'Cost', values: [0, 0, 0] }],
  highlight: [1],
});
assert(findAll(host, (e) => e.tagName === 'SVG').length === 1, 'all-zero finite series must render SVG, not empty state');
assert(findAll(host, (e) => e.tagName === 'CIRCLE' && String(e.className || '').includes('chart-highlight-dot')).length === 1, 'lineChart must render highlight dot');
ch.raf = 99;
ch.destroy();
assert(cancelledRafs.includes(99), 'destroy() must cancelAnimationFrame(this.raf)');
assert(ch.ro.disconnected === true, 'destroy() must disconnect ResizeObserver');

let hbClicks = 0;
const hb = hbarList([{ label: 'A', value: 10 }], { onClick: () => { hbClicks += 1; } });
const hbRow = findAll(hb, (e) => String(e.className || '').includes('hbar-row'))[0];
assert(hbRow.getAttribute('role') === 'button', 'clickable hbarList row needs role=button');
const prevented = hbRow.dispatch('keydown', { key: ' ' });
assert(prevented === true && hbClicks === 1, 'Space key must preventDefault and trigger onClick');

// 8. F-P2-15: format.js duration & midnight h23; debounce.cancel; wtu poolCard unknown license_tier.
const { fmt, setTimezone } = loaded['core/format.js'];
setTimezone('UTC');
assert(fmt.duration(119900) === '2m 0s', 'duration(119900) got: ' + fmt.duration(119900));
assert(fmt.duration(59950) === '1m 0s', 'duration(59950) got: ' + fmt.duration(59950));
assert(fmt.duration(60000) === '1m 0s', 'duration(60000) got: ' + fmt.duration(60000));
assert(fmt.time('2026-12-23T00:00:00Z') === '00:00', 'time midnight got: ' + fmt.time('2026-12-23T00:00:00Z'));
assert(!fmt.dateTime('2026-12-23T00:00:00Z').includes('24:00'), 'dateTime midnight must not use 24:00: ' + fmt.dateTime('2026-12-23T00:00:00Z'));

const { debounce } = loaded['core/dom.js'];
let debCalled = 0;
const deb = debounce(() => { debCalled += 1; }, 100);
deb();
deb.cancel();
fireAllTimers();
assert(debCalled === 0, 'debounce.cancel() must prevent invocation');

const { poolCard } = loaded['pages/wtu.js'];
const unkPool = poolCard({ project: 'p1', location: 'global', license_tier: 'FUTURE_TIER', utilization_pct: 10, usage_wtu: 10, limit_wtu: 100 });
assert(textOf(unkPool).includes('FUTURE_TIER') && !textOf(unkPool).includes('Enterprise Plus'), 'unknown license_tier must not be mislabeled Enterprise Plus: ' + textOf(unkPool));

print('GJS_V2111_OK');
""".replace("JS_ROOT", json.dumps(js_root))
        with tempfile.TemporaryDirectory() as td:
            mjs = os.path.join(td, "v2111.mjs")
            with open(mjs, "w", encoding="utf-8") as fh:
                fh.write(script)
            proc = subprocess.run([gjs, "-m", mjs], text=True, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, f"gjs failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("GJS_V2111_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
