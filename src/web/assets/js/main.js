/**
 * AI Control Plane - application shell and router.
 */
import { h, mount, append, copyText } from './core/dom.js';
import { icon } from './core/icons.js';
import { t, setLocale, getLocale } from './core/i18n.js';
import { fmt, isNum, setTimezone } from './core/format.js';
import { api, setCsrfToken, setUnauthenticatedHandler, setForbiddenHandler, isAbort } from './core/api.js';
import {
  store, on, initState, setRange, syncRangeToToday, setGranularity, setProject, setModel, isModuleEnabled, session, isAdmin, setAvailableMonths, savePrefs,
} from './core/state.js';
import {
  button, iconButton, segmented, openPopover, closePopover, menuItem, badge, banner, toast, initTooltips, statusBadge, errorState,
  alertPermissionRequired, requireAdmin, dateRangeControl, openModal, withExitMotion, initStickyTableHeads, setBusy,
} from './core/components.js';
import { errorText, serverText } from './core/messages.js';
import { applyAccent, brandMark as brandMarkFor, accountAvatar } from './core/brand.js';
import { widgetBoard } from './core/widgets.js';
import './core/motion.js';
import { openAccessDrawer, openChangePasswordDialog } from './pages/settings.js';

export const ROUTES = [
  { path: 'overview', label: 'Overview', icon: 'grid', module: 'overview', group: null, range: true, load: () => import('./pages/overview.js') },
  { path: 'gemini-enterprise', label: 'Gemini Enterprise', icon: 'briefcase', module: 'gemini_enterprise', group: 'Workspace', range: true, load: () => import('./pages/gemini.js') },
  { path: 'notebooklm', label: 'Gemini Notebook', icon: 'book', module: 'notebooklm', group: 'Workspace', range: true, load: () => import('./pages/notebooklm.js') },
  { path: 'gateway', label: 'Agent Gateway', icon: 'share', module: 'agent_gateway', group: 'Gemini Platform', range: true, load: () => import('./pages/gateway.js') },
  { path: 'registry', label: 'Agent Registry', icon: 'box', module: 'agent_registry', group: 'Gemini Platform', range: true, load: () => import('./pages/registry.js') },
  { path: 'deployments', label: 'Deployments', icon: 'server', module: 'agent_deployments', group: 'Gemini Platform', range: true, load: () => import('./pages/deployments.js') },
  { path: 'model-armor', label: 'Model Armor', icon: 'shield', module: 'model_armor', group: 'Gemini Platform', range: true, load: () => import('./pages/armor.js') },
  { path: 'models', label: 'Models & Tokens', icon: 'layers', module: 'model_usage', group: 'Models & Cost', range: true, load: () => import('./pages/models.js') },
  { path: 'finops', label: 'Cost & FinOps', icon: 'card', module: 'finops', group: 'Models & Cost', range: true, load: () => import('./pages/finops.js') },
  { path: 'chargeback', label: 'Chargeback', icon: 'pie', module: 'chargeback', group: 'Models & Cost', range: true, load: () => import('./pages/chargeback.js') },
  { path: 'users', label: 'Users & Access', icon: 'users', module: 'users', group: 'Governance', range: true, load: () => import('./pages/users.js') },
  { path: 'antigravity', label: 'Antigravity Controls', icon: 'sliders', module: 'antigravity', group: 'Governance', range: false, load: () => import('./pages/antigravity.js') },
  { path: 'wtu', label: 'WTU Pools & Quota', icon: 'gauge', module: 'antigravity', group: 'Governance', range: false, load: () => import('./pages/wtu.js') },
  { path: 'extensions', label: 'Telemetry Extensions', icon: 'plug', module: 'telemetry', group: 'Extend', range: true, load: () => import('./pages/telemetry.js') },
  { path: 'analyst', label: 'AI Analyst', icon: 'spark', module: 'analyst', group: 'Extend', range: false, load: () => import('./pages/analyst.js') },
  { path: 'settings', label: 'Settings', icon: 'settings', module: null, group: null, range: false, footer: true, load: () => import('./pages/settings.js') },
];

const app = document.getElementById('app');
const shell = {};
let current = { route: null, controller: null, cleanup: null };
let healthState = null;
let aiModels = null;

/* ------------------------------------------------------------------ theme */

const THEME_KEY = 'cp.theme';

function themeMeta() {
  return document.querySelector('meta[name="color-scheme"]');
}

function storedTheme() {
  try { return localStorage.getItem(THEME_KEY); } catch (e) { return null; }
}

function currentTheme() {
  const v = storedTheme();
  return v === 'light' || v === 'dark' ? v : 'system';
}

function applyTheme(mode, persist = true) {
  const meta = themeMeta();
  if (mode === 'light' || mode === 'dark') {
    meta.content = mode;
    if (persist) { try { localStorage.setItem(THEME_KEY, mode); } catch (e) { /* ignore */ } }
  } else {
    meta.content = 'light dark';
    if (persist) { try { localStorage.removeItem(THEME_KEY); } catch (e) { /* ignore */ } }
  }
}

window.addEventListener('storage', (e) => {
  if (e.key === THEME_KEY) applyTheme(e.newValue === 'light' || e.newValue === 'dark' ? e.newValue : 'system', false);
});

/* ------------------------------------------------------------------ boot */

function fatal(title, text, retry = true) {
  app.className = '';
  app.removeAttribute('aria-busy');
  mount(app, h('div', { class: 'fatal' },
    h('div', { class: 'boot-mark' }),
    h('h1', null, title),
    h('p', null, text),
    retry ? button({ label: t('Reload'), icon: 'refresh', variant: 'primary', onClick: () => window.location.reload() }) : null));
}

let redirectingToSignIn = false;

/** Full navigation to the sign-in page; the current screen becomes the post-sign-in destination. */
function goToSignIn(reason) {
  if (redirectingToSignIn) return;
  redirectingToSignIn = true;
  const next = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  const params = new URLSearchParams({ next });
  if (reason) params.set('reason', reason);
  window.location.assign(`/login?${params.toString()}`);
}

/** Full navigation to the mandatory initial administrator password-change form. */
function goToPasswordChange() {
  if (redirectingToSignIn) return;
  redirectingToSignIn = true;
  const next = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  const params = new URLSearchParams({ change_password: '1' });
  if (next && next !== '/') params.set('next', next);
  window.location.replace(`/login?${params.toString()}`);
}

async function boot() {
  initTooltips();
  setUnauthenticatedHandler(() => goToSignIn('session'));
  setForbiddenHandler((err) => {
    if (err && err.code === 'password_change_required') {
      goToPasswordChange();
      return;
    }
    alertPermissionRequired({ reason: err && err.message });
  });
  let bootRes;
  try {
    bootRes = await api.get('/api/v1/bootstrap');
  } catch (err) {
    if (err.status === 401) return goToSignIn(null);
    if (err.code === 'password_change_required') return goToPasswordChange();
    return fatal(t('Unable to load the workspace'), errorText(err) || t('The server could not be reached.'));
  }
  const data = bootRes.data;
  if (data && data.session && data.session.mustChangePassword) {
    return goToPasswordChange();
  }
  setCsrfToken(data.session && data.session.csrfToken);
  initState(data);
  setLocale(store.locale);
  setTimezone(data.workspace && data.workspace.timezone);
  applyAccent(data.branding && data.branding.accentColor);
  if (currentTheme() === 'system' && data.branding && ['light', 'dark'].includes(data.branding.defaultTheme)) {
    applyTheme(data.branding.defaultTheme, false);
  }
  buildShell();
  window.addEventListener('hashchange', route);
  on('range', () => {
    updateRangeControl();
    if (!current.route || !current.route.range) return;
    if (current.route.path === 'chargeback') {
      const { query } = parseHash();
      if (query.get('view') === 'budgets') return;
      const maxYm = String((store.boot && store.boot.workspace && store.boot.workspace.today) || '').slice(0, 7);
      let ym = String(store.range.end || '').slice(0, 7);
      if (/^\d{4}-(0[1-9]|1[0-2])$/.test(ym)) {
        if (/^\d{4}-(0[1-9]|1[0-2])$/.test(maxYm) && ym > maxYm) ym = maxYm;
        const targetHash = `#/chargeback?month=${ym}`;
        if (window.location.hash !== targetHash) {
          window.location.hash = targetHash;
          return;
        }
      }
    }
    renderPage();
  });
  on('project', () => { renderWorkspaceChip(); loadAvailableMonths(); });
  // The filter chip in page headers (components.js) asks the shell to show every connected project again.
  window.addEventListener('cp:clear-project', () => selectProject('all', connectedProjects(store.boot.workspace || {})));
  document.addEventListener('keydown', onGlobalKey);
  route();
  maybeOpenCapsTimezoneModal();
  loadHealth(false);
  loadAvailableMonths();
}

let monthsSeq = 0;

async function loadAvailableMonths() {
  const seq = ++monthsSeq;
  try {
    const params = store.project && store.project !== 'all' ? { project: store.project } : null;
    const res = await api.get('/api/v1/system/available-months', params);
    if (seq === monthsSeq && res && res.data) setAvailableMonths(res.data);
  } catch (e) {
    /* keep fallback to current month without alarming the user */
  }
}

/* ------------------------------------------------------------------ shell */

function productName() {
  return (store.boot.product && store.boot.product.name) || 'AI Control Plane';
}

function orgName() {
  return (store.boot.branding && store.boot.branding.organizationName) || '';
}

function brandMark() {
  return brandMarkFor(store.boot.branding);
}

function buildShell() {
  app.className = ['app', store.sidebarCollapsed ? 'sidebar-collapsed' : ''].join(' ');
  app.removeAttribute('aria-busy');
  shell.wsSlot = h('div', { class: 'sidebar-head' });
  shell.nav = h('nav', { class: 'nav', 'aria-label': t('Primary') });
  shell.sidebar = h('aside', { class: 'sidebar' },
    shell.wsSlot,
    shell.nav,
    shell.navFooter = h('div', { class: 'sidebar-footer' }));
  shell.crumbs = h('div', { class: 'crumbs' });
  shell.rangeSlot = h('div', { class: 'row' });
  shell.refreshBtn = iconButton('refresh', { title: t('Refresh data'), onClick: () => renderPage(true) });
  shell.healthBtn = h('button', {
    type: 'button', class: ['icon-btn', 'health-btn', 'hide-mobile'], onclick: (e) => openHealth(e.currentTarget),
    'aria-label': t('Data source health'), 'aria-haspopup': 'dialog', title: t('Data source health'),
  }, icon('database', { size: 16 }), h('span', { class: 'dot' }));
  shell.modelBtn = h('button', { type: 'button', class: ['control', 'mono-value', 'hide-mobile'], onclick: (e) => openModelMenu(e.currentTarget), title: t('AI engine used for analysis') },
    icon('spark', { size: 14 }), h('span', { class: 'control-value' }), h('span', { class: 'chev' }, icon('chevron-down', { size: 13 })));
  const menuBtn = iconButton('menu', { title: t('Open navigation'), onClick: () => app.classList.toggle('mobile-nav-open') });
  menuBtn.classList.add('show-mobile');
  const searchBtn = iconButton('search', { title: `${t('Search and commands')} (Ctrl K)`, onClick: openPalette });
  searchBtn.classList.add('show-mobile');
  const mac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
  shell.topbar = h('header', { class: 'topbar' },
    h('div', { class: 'topbar-left' }, menuBtn, shell.crumbs),
    h('div', { class: 'topbar-right' },
      shell.rangeSlot,
      shell.refreshBtn,
      h('span', { class: ['topbar-sep', 'hide-mobile'], 'aria-hidden': 'true' }),
      h('button', { type: 'button', class: ['topbar-search', 'hide-mobile'], onclick: openPalette, 'aria-label': `${t('Search and commands')} (${mac ? '\u2318K' : 'Ctrl K'})` },
        icon('search', { size: 14 }), h('span', null, `${t('Search')}\u2026`), h('kbd', null, mac ? '\u2318K' : 'Ctrl K')),
      searchBtn,
      shell.healthBtn,
      h('button', { type: 'button', class: 'avatar-btn', onclick: (e) => openUserMenu(e.currentTarget), 'aria-label': t('Account menu'), 'aria-haspopup': 'dialog' },
        accountAvatar(displaySession()))));
  shell.banners = h('div', { class: 'banner-region' });
  shell.content = h('main', { class: 'content', id: 'main', tabindex: '-1' });
  // Thin indeterminate bar under the top bar while a page loads or refreshes (Vercel / GitHub style).
  shell.progress = h('div', { class: 'route-progress', 'aria-hidden': 'true' }, h('span'));
  shell.topbar.append(shell.progress);
  shell.main = h('div', { class: 'main' }, shell.topbar, shell.banners, shell.content);
  const scrim = h('div', { class: 'nav-scrim', 'aria-hidden': 'true', onclick: () => app.classList.remove('mobile-nav-open') });
  const skip = h('a', { class: 'skip-link', href: '#main', onclick: (e) => { e.preventDefault(); shell.content.focus(); } }, t('Skip to content'));
  mount(app, skip, shell.sidebar, scrim, shell.main);
  initStickyTableHeads(shell.main, () => Math.max(0, shell.topbar.getBoundingClientRect().bottom));
  if (!shell.navKeyBound) {
    shell.navKeyBound = true;
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') app.classList.remove('mobile-nav-open'); });
  }
  renderWorkspaceChip();
  renderNav();
  renderModelButton();
  renderBanners();
  updateHealthButton();
}

function renderWorkspaceChip() {
  if (!shell.wsSlot) return;
  mount(shell.wsSlot, workspaceChip());
}

function connectedProjects(ws) {
  return Array.isArray(ws.projects) && ws.projects.length ? ws.projects : (ws.projectId ? [ws.projectId] : []);
}

function selectedProjectOf(projects) {
  return store.project && store.project !== 'all' && projects.includes(store.project) ? store.project : 'all';
}

/** Stable color per project id for its initial badge in the project menu. */
function projectHue(id) {
  let n = 0;
  for (const ch of String(id)) n = (n * 31 + ch.charCodeAt(0)) % 360;
  return `hsl(${n} 52% 42%)`;
}

/** Workspace switcher (top left): product name over the project scope; opens the project menu. */
function workspaceChip() {
  const ws = store.boot.workspace || {};
  const projects = connectedProjects(ws);
  const sel = selectedProjectOf(projects);
  const filtered = sel !== 'all';
  let scope = orgName() || t('Workspace not configured');
  if (ws.projectId) {
    if (filtered) scope = sel;
    else scope = projects.length > 1 ? t('All projects \u00b7 {n}', { n: projects.length }) : ws.projectId;
  }
  return h('button', {
    type: 'button',
    class: ['ws-switch', filtered ? 'filtered' : ''],
    'aria-haspopup': ws.projectId ? 'dialog' : null,
    'aria-expanded': ws.projectId ? 'false' : null,
    'aria-label': `${productName()}, ${scope}`,
    title: projects.length ? `${t('Connected projects ({n})', { n: projects.length })}: ${projects.join(', ')}` : null,
    onclick: (e) => { if (ws.projectId) openProjectMenu(e.currentTarget, ws, projects); },
  },
    brandMark(),
    h('span', { class: 'ws-switch-text' },
      h('span', { class: 'ws-switch-name' }, productName()),
      h('span', { class: 'ws-switch-scope' },
        ws.projectId ? h('span', { class: ['dot', filtered ? 'dot-info' : 'dot-success'] }) : null,
        h('span', { class: 'ws-switch-scope-text' }, scope))),
    ws.projectId ? h('span', { class: 'ws-switch-chev' }, icon('chevrons-up-down', { size: 14 })) : null);
}

function selectProject(p, projects) {
  setProject(p);
  toast({
    title: p === 'all' ? t('Viewing all connected projects ({n})', { n: projects.length }) : t('Filtered to project: {id}', { id: p }),
    tone: 'info',
    timeout: 2200,
  });
}

function openProjectMenu(anchor, ws, projects) {
  openPopover(anchor, (close) => {
    const sel = selectedProjectOf(projects);
    const choose = (p) => { close(); if (p !== sel) selectProject(p, projects); };
    const detailMap = new Map(((ws && ws.projectDetails) || []).map((d) => [d.id, d]));
    const item = ({ value, lead, name, tag, sub, label }) => h('button', {
      type: 'button', class: 'ws-item', role: 'menuitemradio', 'aria-checked': sel === value ? 'true' : 'false',
      dataset: { project: value, label: label || name || '' }, onclick: () => choose(value),
    }, lead,
    h('span', { class: 'ws-item-body' },
      h('span', { class: 'ws-item-name' }, h('span', null, name), tag || null),
      sub ? h('span', { class: 'ws-item-sub' }, sub) : null),
    sel === value ? h('span', { class: 'ws-item-check' }, icon('check', { size: 14 })) : null);

    const rows = projects.map((p) => {
      const detail = detailMap.get(p);
      const disp = detail && (detail.displayName || detail.name);
      const sub = [];
      if (disp && disp !== p) sub.push(disp);
      const src = detail && detail.source;
      if (src === 'scope') sub.push(t('In scope'));
      else if (src === 'discovered' || src === 'auto_discovered') sub.push(t('Auto-discovered'));
      else if (src === 'pinned' || src === 'configured') sub.push(t('Pinned'));
      if (detail && detail.capsManaged === false) sub.push(t('Not tracked by Caps API'));
      const isHub = p === ws.projectId || src === 'hub' || src === 'primary';
      const lead = h('span', { class: 'ws-avatar', 'aria-hidden': 'true' }, p.slice(0, 1).toUpperCase());
      lead.style.setProperty('--ws-hue', projectHue(p));
      return item({
        value: p,
        lead,
        name: p,
        label: disp || p,
        tag: isHub ? badge(t('Hub'), 'neutral', { size: 'sm' }) : null,
        sub: sub.join(' \u00b7 ') || null,
      });
    });
    const list = h('div', { class: 'ws-menu-list', role: 'menu', 'aria-label': t('Projects') },
      item({ value: 'all', lead: h('span', { class: ['ws-avatar', 'all'], 'aria-hidden': 'true' }, icon('layers', { size: 13 })), name: t('All projects'), sub: t('{n} projects', { n: projects.length }) }),
      rows);
    const empty = h('div', { class: 'ws-menu-empty', hidden: true }, t('No matching projects'));
    let search = null;
    if (projects.length > 6) {
      const input = h('input', { class: 'input', type: 'search', placeholder: t('Search projects'), 'aria-label': t('Search projects'), autocomplete: 'off' });
      input.addEventListener('input', () => {
        const q = input.value.trim().toLowerCase();
        let shown = 0;
        rows.forEach((row) => {
          const hit = !q || row.dataset.project.toLowerCase().includes(q) || (row.dataset.label || '').toLowerCase().includes(q);
          row.hidden = !hit;
          if (hit) shown += 1;
        });
        empty.hidden = shown > 0;
      });
      search = h('div', { class: 'ws-menu-search' }, input);
    }
    return h('div', { class: 'ws-menu' },
      h('div', { class: 'ws-menu-head' },
        h('span', { class: 'ws-menu-title' }, t('Projects')),
        orgName() ? h('span', { class: 'ws-menu-org' }, orgName()) : null),
      search,
      list,
      empty,
      h('div', { class: 'menu-sep' }),
      menuItem({ label: t('Manage connected projects'), iconName: 'settings', onClick: () => { close(); window.location.hash = '#/settings/workspace'; } }));
  }, { align: 'start' });
}

function visibleRoutes() {
  return ROUTES.filter((r) => !r.module || isModuleEnabled(r.module));
}

function renderNav() {
  const groups = [];
  for (const r of visibleRoutes().filter((x) => !x.footer)) {
    let g = groups.find((x) => x.name === r.group);
    if (!g) { g = { name: r.group, items: [] }; groups.push(g); }
    g.items.push(r);
  }
  const active = current.route ? current.route.path : null;
  const link = (r) => h('a', {
    class: ['nav-item', r.path === active ? 'active' : ''],
    href: `#/${r.path}`,
    title: t(r.label),
    'aria-current': r.path === active ? 'page' : null,
    onclick: () => app.classList.remove('mobile-nav-open'),
  }, h('span', { class: 'nav-icon' }, icon(r.icon, { size: 16 })), h('span', { class: 'nav-label' }, t(r.label)));
  mount(shell.nav, groups.map((g) => h('div', { class: 'nav-group' },
    g.name ? h('div', { class: 'nav-group-label' }, t(g.name)) : null,
    g.items.map(link))));
  mount(shell.navFooter,
    ROUTES.filter((r) => r.footer).map(link),
    h('button', {
      type: 'button', class: ['nav-item', 'hide-mobile'], title: t('Collapse sidebar'),
      onclick: () => {
        store.sidebarCollapsed = !store.sidebarCollapsed;
        app.classList.toggle('sidebar-collapsed', store.sidebarCollapsed);
        savePrefs();
      },
    }, h('span', { class: 'nav-icon' }, icon('sidebar', { size: 16 })), h('span', { class: 'nav-label' }, t('Collapse sidebar'))));
}

function formatPricingAlertLine(a) {
  if (!a) return '';
  if (a.kind === 'fx') {
    const sign = isNum(a.pctChange) && a.pctChange > 0 ? '+' : '';
    const pair = a.target || `USD/${a.currency || ''}`;
    const ccy = a.currency || (pair.includes('/') ? pair.split('/')[1] : '');
    const dec = isNum(a.after) && a.after >= 100 ? 2 : 4;
    return `${pair}: ${fmt.num(a.before, dec)} \u2192 ${fmt.num(a.after, dec)}${ccy ? ` ${ccy}` : ''} (${sign}${fmt.num(a.pctChange, 2)}%)`;
  }
  if (a.kind === 'new_model') {
    return `${a.label || a.target}: ${t('New official model price')} (${fmt.currency(a.after, 'USD', { precise: true })} / 1M)`;
  }
  const sign = isNum(a.pctChange) && a.pctChange > 0 ? '+' : '';
  return `${a.label || a.target} (${a.field}): ${fmt.currency(a.before, 'USD', { precise: true })} \u2192 ${fmt.currency(a.after, 'USD', { precise: true })} / 1M (${sign}${fmt.num(a.pctChange, 1)}%)`;
}

function renderBanners() {
  const list = [];
  const ws = store.boot.workspace || {};
  if (!ws.configured) {
    list.push(banner({
      tone: 'warning',
      title: t('Workspace not configured'),
      text: t('Connect a Google Cloud project, the audit log dataset and the billing export table to start collecting governance data.'),
      actions: button({ label: t('Configure'), size: 'sm', variant: 'primary', onClick: () => { if (!requireAdmin(t('Configure workspace'))) return; window.location.hash = '#/settings/workspace'; } }),
    }));
  }
  const pa = store.boot.pricingAlerts;
  if (pa && pa.unacknowledgedCount > 0) {
    const items = (pa.alerts || []).slice(0, 3).map(formatPricingAlertLine).filter(Boolean);
    const ackBtn = isAdmin() ? button({
      label: t('Acknowledge'),
      size: 'sm',
      onClick: async () => {
        try {
          const res = await api.post('/api/v1/finops/pricing/ack', { all: true });
          store.boot.pricingAlerts = { ...pa, unacknowledgedCount: res.data.unacknowledgedCount || 0, alerts: res.data.alerts || [] };
          renderBanners();
          toast({ title: t('Pricing alerts acknowledged'), tone: 'success', timeout: 2200 });
        } catch (err) {
          toast({ title: t('Update failed'), text: errorText(err), tone: 'danger' });
        }
      },
    }) : null;
    list.push(banner({
      tone: 'warning',
      title: t('Official token prices or exchange rates changed ({n})', { n: pa.unacknowledgedCount }),
      text: items.join(' \u00b7 '),
      actions: h('div', { class: 'row' },
        button({ label: t('Cost & FinOps'), size: 'sm', variant: 'primary', onClick: () => { window.location.hash = '#/finops'; } }),
        ackBtn),
    }));
  }
  const tr = store.boot.telemetryRouting;
  if (tr && tr.paused > 0 && isModuleEnabled('telemetry')) {
    list.push(banner({
      tone: 'warning',
      title: t('{n} telemetry BigQuery routes paused by budget control', { n: tr.paused }),
      text: t('Daily volume budget reached. Paused sinks do not export more entries until resumed or the next local day.'),
      actions: button({ label: t('Telemetry Extensions'), size: 'sm', variant: 'primary', onClick: () => { window.location.hash = '#/extensions'; } }),
    }));
  }
  const tzMm = capsTimezoneMismatchState();
  if (tzMm && isTzMismatchDismissed(tzMm.capsTz, tzMm.wsTz)) {
    const notice = banner({
      tone: 'warning',
      iconName: 'clock',
      title: t('Caps API time zone mismatch'),
      text: t('Caps API ({capsTz}) differs from this workspace ({wsTz}). Daily usage and cost totals may cover different hours.', { capsTz: tzMm.capsTz, wsTz: tzMm.wsTz }),
      actions: button({
        label: t('Fix now'),
        size: 'sm',
        variant: 'primary',
        onClick: (e) => { e.stopPropagation(); openCapsTimezoneModal({ auto: false }); },
      }),
    });
    notice.classList.add('banner-clickable', 'tz-mismatch-banner');
    notice.tabIndex = 0;
    notice.addEventListener('click', (e) => {
      if (!e.target.closest('button, a')) openCapsTimezoneModal({ auto: false });
    });
    notice.addEventListener('keydown', (e) => {
      if ((e.key === 'Enter' || e.key === ' ') && e.target === notice) {
        e.preventDefault();
        openCapsTimezoneModal({ auto: false });
      }
    });
    list.push(notice);
  }
  const s = session();
  if (s.piiMasked) {
    list.push(banner({ tone: 'neutral', iconName: 'eye-off', title: t('Viewer mode'), text: t('Personal data such as user emails and prompt text is masked for your role.') }));
  }
  mount(shell.banners, list);
}

function renderCrumbs(r) {
  mount(shell.crumbs,
    r.group ? h('span', { class: 'crumb-group' }, t(r.group)) : null,
    r.group ? h('span', { class: 'crumb-sep' }, icon('chevron-right', { size: 13 })) : null,
    h('span', { class: 'crumb-page' }, t(r.label)));
}

/* ------------------------------------------------------------------ date range */

function rangeMonthScope() {
  const path = (current.route && current.route.path) || '';
  if (path === 'models') return 'models';
  if (path === 'users') return 'users';
  if (path === 'antigravity' || path === 'chargeback') return 'antigravity';
  return 'all';
}

function updateRangeControl() {
  if (!current.route || !current.route.range) { mount(shell.rangeSlot); return; }
  const btn = dateRangeControl({
    getState: () => ({ preset: store.range.preset, start: store.range.start, end: store.range.end }),
    scope: () => rangeMonthScope(),
    onSelect: ({ preset, start, end }) => setRange(preset, start, end),
  });
  if (current.route.path === 'chargeback') {
    mount(shell.rangeSlot, btn);
    return;
  }
  const gran = segmented([{ value: 'day', label: t('Daily') }, { value: 'week', label: t('Weekly') }], store.granularity, (v) => setGranularity(v), { label: t('Granularity') });
  gran.classList.add('hide-mobile');
  mount(shell.rangeSlot, btn, gran);
}

/* ------------------------------------------------------------------ health */

async function loadHealth(force) {
  try {
    const res = await api.get('/api/v1/health', force ? { refresh: 1 } : null);
    healthState = res.data.checks || [];
    if (res.data && res.data.capsApi && store.boot) store.boot.capsApi = res.data.capsApi;
  } catch (e) {
    healthState = [{ id: 'server', label: t('Control plane server'), status: 'error', detail: errorText(e) }];
  }
  updateHealthButton();
  renderBanners();
  maybeOpenCapsTimezoneModal();
}

/* ------------------------------------------------------------------ Caps API timezone sync */

function capsTimezoneMismatchState() {
  if (!isAdmin()) return null;
  const caps = store.boot && store.boot.capsApi;
  const wsTz = (caps && caps.workspaceTimezone) || (store.boot && store.boot.workspace && store.boot.workspace.timezone) || '';
  const capsTz = (caps && caps.timezone) || '';
  if (!caps || !caps.configured || !caps.reachable || !caps.timezoneMismatch || !capsTz || !wsTz || capsTz === wsTz) {
    return null;
  }
  return { caps, capsTz, wsTz };
}

const tzDismissedMem = new Set();

function tzDismissKey(capsTz, wsTz) {
  return `acp.tzMismatchDismissed.${capsTz}.${wsTz}`;
}

function isTzMismatchDismissed(capsTz, wsTz) {
  const key = tzDismissKey(capsTz, wsTz);
  if (tzDismissedMem.has(key)) return true;
  try { return sessionStorage.getItem(key) === '1'; } catch (e) { return false; }
}

function markTzMismatchDismissed(capsTz, wsTz) {
  const key = tzDismissKey(capsTz, wsTz);
  tzDismissedMem.add(key);
  try { sessionStorage.setItem(key, '1'); } catch (e) { /* ignore */ }
}

function maybeOpenCapsTimezoneModal() {
  const mm = capsTimezoneMismatchState();
  if (!mm) return;
  if (isTzMismatchDismissed(mm.capsTz, mm.wsTz)) return;
  if (document.querySelector('dialog[open]')) return;
  openCapsTimezoneModal({ auto: true });
}

function openCapsTimezoneModal({ auto = false } = {}) {
  const mm = capsTimezoneMismatchState();
  if (!mm) return null;
  if (document.querySelector('dialog.tz-mismatch-modal[open]')) return null;
  const { caps, capsTz, wsTz } = mm;
  let resolved = false;
  let fallbackBox = null;

  const syncBtn = button({
    label: t('Sync Caps API to {tz} now', { tz: wsTz }),
    icon: 'refresh',
    variant: 'primary',
    cls: 'btn-block',
  });
  const wsBtn = button({
    label: t('Set this workspace to {tz}', { tz: capsTz }),
    icon: 'clock',
    variant: 'secondary',
    cls: 'btn-block',
  });
  const laterBtn = button({
    label: t('Later'),
    variant: 'ghost',
  });

  const modal = openModal({
    title: t('Caps API time zone mismatch'),
    subtitle: t('Daily usage and cost totals may cover different hours.'),
    dismissible: true,
    onClose: () => {
      if (!resolved) {
        markTzMismatchDismissed(capsTz, wsTz);
        renderBanners();
      }
    },
    body: (el, dialog) => {
      dialog.classList.add('tz-mismatch-modal');
      if (auto) dialog.dataset.autoOpened = '1';

      const compare = h('div', { class: 'tz-compare' },
        h('div', { class: ['tz-card', 'tz-card-warn'] },
          h('div', { class: 'tz-card-head' },
            h('span', { class: 'tz-card-label' }, t('Caps API')),
            caps.version ? badge(`v${caps.version}`, 'neutral', { size: 'sm' }) : null),
          h('div', { class: ['tz-card-value', 'mono'] }, capsTz),
          h('div', { class: 'tz-card-meta' }, t('Usage day boundary'))),
        h('div', { class: 'tz-compare-arrow', 'aria-hidden': 'true' }, icon('arrow-right', { size: 16 })),
        h('div', { class: ['tz-card', 'tz-card-target'] },
          h('div', { class: 'tz-card-head' },
            h('span', { class: 'tz-card-label' }, t('Workspace'))),
          h('div', { class: ['tz-card-value', 'mono'] }, wsTz),
          h('div', { class: 'tz-card-meta' }, t('Dashboard display & range'))));

      const explain = h('p', { class: 'tz-explain' },
        t('The Caps API counts daily usage in {capsTz}, while this workspace displays dates in {wsTz}. Align both to the same time zone so daily usage, cost, and cap totals match.', { capsTz, wsTz }));

      const actions = h('div', { class: 'tz-actions' }, syncBtn, wsBtn);
      fallbackBox = h('div', { class: 'tz-fallback', hidden: true });

      append(el, [compare, explain, actions, fallbackBox]);
    },
    footer: (el, dialog) => {
      laterBtn.addEventListener('click', () => dialog.close('later'));
      append(el, [laterBtn]);
    },
  });

  const renderFallback = (command) => {
    if (!fallbackBox) return;
    const cmdText = String(command || '');
    const copyBtn = button({
      label: t('Copy'),
      icon: 'copy',
      size: 'sm',
      onClick: async () => {
        try {
          await copyText(cmdText);
          toast({ title: t('Copied to clipboard'), tone: 'success', timeout: 2200 });
        } catch (err) {
          toast({ title: t('Copy failed'), tone: 'danger' });
        }
      },
    });
    const recheckBtn = button({
      label: t('Re-check'),
      icon: 'refresh',
      size: 'sm',
      variant: 'primary',
      onClick: async () => {
        setBusy(recheckBtn, true, t('Checking'));
        try {
          await loadHealth(true);
          if (!capsTimezoneMismatchState()) {
            resolved = true;
            modal.close('rechecked');
            toast({ title: t('Caps API time zone aligned'), text: t('Caps API is now aligned to {tz}.', { tz: wsTz }), tone: 'success' });
            renderBanners();
            renderPage(true);
          } else {
            const curTz = (store.boot && store.boot.capsApi && store.boot.capsApi.timezone) || capsTz;
            toast({
              title: t('Caps API time zone mismatch'),
              text: t('Caps API is still reporting {tz}. Wait a moment after updating Cloud Run and try again.', { tz: curTz }),
              tone: 'warning',
            });
          }
        } finally {
          setBusy(recheckBtn, false);
        }
      },
    });
    mount(fallbackBox,
      banner({
        tone: 'warning',
        title: t('Caps API environment update required'),
        text: t('This Caps API version does not support runtime time zone updates. Run the command below in Cloud Shell or a terminal, then select Re-check.'),
      }),
      h('pre', { class: ['code-block', 'wrap', 'tz-cmd'] }, cmdText),
      h('div', { class: ['row', 'tz-fallback-actions'] }, copyBtn, recheckBtn));
    fallbackBox.hidden = false;
  };

  syncBtn.addEventListener('click', async () => {
    setBusy(syncBtn, true, t('Syncing'));
    wsBtn.disabled = true;
    try {
      const res = await api.post('/api/v1/system/caps-timezone', { timezone: wsTz });
      const data = (res && res.data) || {};
      if (data.capsApi && store.boot) store.boot.capsApi = data.capsApi;
      if (data.synced) {
        resolved = true;
        modal.close('synced');
        toast({
          title: t('Caps API time zone synced'),
          text: t('Caps API is now aligned to {tz}.', { tz: data.timezone || wsTz }),
          tone: 'success',
        });
        await loadHealth(true);
        renderBanners();
        renderPage(true);
      } else {
        renderFallback(data.command || '');
      }
    } catch (err) {
      toast({ title: t('Update failed'), text: errorText(err), tone: 'danger' });
    } finally {
      setBusy(syncBtn, false);
      wsBtn.disabled = false;
    }
  });

  wsBtn.addEventListener('click', async () => {
    setBusy(wsBtn, true, t('Saving'));
    syncBtn.disabled = true;
    try {
      await api.post('/api/v1/settings', { section: 'workspace', values: { timezone: capsTz } });
      resolved = true;
      modal.close('workspace_updated');
      toast({
        title: t('Workspace time zone updated'),
        text: t('This workspace now uses {tz}.', { tz: capsTz }),
        tone: 'success',
      });
      await reloadBootstrap();
      await loadHealth(true);
      renderBanners();
      renderPage(true);
    } catch (err) {
      toast({ title: t('Update failed'), text: errorText(err), tone: 'danger' });
    } finally {
      setBusy(wsBtn, false);
      syncBtn.disabled = false;
    }
  });

  return modal;
}

function healthTone() {
  if (!healthState) return 'neutral';
  if (healthState.some((c) => c.status === 'error')) return 'danger';
  if (healthState.some((c) => c.status === 'warning')) return 'warning';
  return 'success';
}

function updateHealthButton() {
  if (!shell.healthBtn) return;
  const d = shell.healthBtn.querySelector('.dot');
  d.className = `dot dot-${healthTone()}`;
}

function openHealth(anchor) {
  openPopover(anchor, (close) => {
    const list = h('div', { class: 'checklist' });
    const renderList = () => {
      if (!healthState) { mount(list, h('div', { class: 'loading-row' }, h('span', { class: 'spinner' }), t('Running checks'))); return; }
      mount(list, healthState.map((c) => h('div', { class: 'check-item' },
        h('span', { class: ['ci-icon', c.status === 'ok' ? 'ok' : c.status === 'error' ? 'no' : 'warn'] },
          icon(c.status === 'ok' ? 'check-circle' : c.status === 'error' ? 'x-circle' : c.status === 'unconfigured' ? 'minus' : 'alert-triangle', { size: 15 })),
        h('div', { class: 'ci-text' },
          h('div', null, t(c.label || c.id)),
          c.detail ? h('div', { class: 'ci-sub' }, serverText(c.detail)) : null,
          c.id === 'caps_api' && capsTimezoneMismatchState()
            ? h('div', { class: 'ci-actions' },
              button({
                label: t('Fix now'),
                icon: 'clock',
                size: 'xs',
                variant: 'primary',
                onClick: () => { close(); openCapsTimezoneModal({ auto: false }); },
              }))
            : null),
        typeof c.latencyMs === 'number' ? h('span', { class: 'muted tabular' }, fmt.duration(c.latencyMs)) : null)));
    };
    renderList();
    const rerun = button({
      label: t('Re-run checks'), icon: 'refresh', size: 'sm',
      onClick: async () => { healthState = null; renderList(); await loadHealth(true); renderList(); },
    });
    return h('div', { class: 'popover-body' },
      h('div', { class: 'row between' }, h('strong', null, t('Data source health')), rerun),
      list);
  }, { wide: true });
}

/* ------------------------------------------------------------------ AI engine */

function renderModelButton() {
  const enabled = isModuleEnabled('analyst') || isModuleEnabled('finops');
  shell.modelBtn.hidden = !enabled || !store.model;
  const val = shell.modelBtn.querySelector('.control-value');
  if (val) val.textContent = store.model || '';
}

async function openModelMenu(anchor) {
  if (!aiModels) {
    try {
      const res = await api.get('/api/v1/ai/models');
      aiModels = res.data;
    } catch (e) {
      aiModels = { defaultModel: store.boot.aiEngine.defaultModel, models: (store.boot.aiEngine.models || []).map((id) => ({ id, allowed: true, source: 'configured' })) };
    }
  }
  openPopover(anchor, (close) => h('div', null,
    h('div', { class: 'menu-label' }, t('AI engine')),
    (aiModels.models || []).filter((m) => m.allowed !== false).map((m) => menuItem({
      label: m.id,
      desc: m.id === aiModels.defaultModel ? t('Workspace default') : (m.source === 'discovered' ? t('Discovered in this project') : null),
      checked: store.model === m.id,
      onClick: () => { close(); setModel(m.id); renderModelButton(); toast({ title: t('AI engine switched'), text: m.id, tone: 'success', timeout: 2500 }); },
    })),
    h('div', { class: 'menu-sep' }),
    h('div', { class: 'menu-label' }, t('Used by AI Analyst and FinOps analysis'))), { wide: false });
}

/* ------------------------------------------------------------------ user menu */

function openUserMenu(anchor) {
  const s = displaySession();
  const guest = s.authMode === 'guest';
  const theme = currentTheme();
  const display = s.name || s.email || t('Unknown user');
  openPopover(anchor, (close) => h('div', null,
    h('div', { class: 'menu-header' },
      accountAvatar(s, 'lg'),
      h('div', { class: 'who' }, h('strong', { title: s.email || '' }, display),
        s.name && s.email ? h('span', { title: s.email }, s.email) : null,
        h('span', null, guest ? t('Read-only, identifiers hidden') : `${s.role === 'admin' ? t('Administrator') : t('Viewer')} \u00b7 ${authLabel(s.authMode)}`))),
    h('div', { class: 'menu-label' }, t('Theme')),
    menuItem({ label: t('System'), iconName: 'monitor', checked: theme === 'system', onClick: () => { close(); applyTheme('system'); } }),
    menuItem({ label: t('Light'), iconName: 'sun', checked: theme === 'light', onClick: () => { close(); applyTheme('light'); } }),
    menuItem({ label: t('Dark'), iconName: 'moon', checked: theme === 'dark', onClick: () => { close(); applyTheme('dark'); } }),
    h('div', { class: 'menu-sep' }),
    h('div', { class: 'menu-label' }, t('Language')),
    menuItem({ label: 'English', iconName: 'globe', checked: getLocale() === 'en', onClick: () => { close(); switchLocale('en'); } }),
    menuItem({ label: '\ud55c\uad6d\uc5b4', iconName: 'globe', checked: getLocale() === 'ko', onClick: () => { close(); switchLocale('ko'); } }),
    h('div', { class: 'menu-sep' }),
    menuItem({ label: t('Add account'), iconName: 'plus', onClick: () => { close(); if (!requireAdmin(t('Add account / Manage access control'))) return; openAccessDrawer({ onChanged: () => { if (current.route && (current.route.path === 'users' || current.route.path === 'settings')) renderPage(); } }); } }),
    menuItem({ label: t('Access control'), iconName: 'lock', onClick: () => { close(); window.location.hash = '#/settings/access'; } }),
    menuItem({ label: t('Settings'), iconName: 'settings', onClick: () => { close(); window.location.hash = '#/settings'; } }),
    menuItem({ label: t('Keyboard shortcuts'), iconName: 'command', onClick: () => { close(); openShortcuts(); } }),
    !guest && s.authMode === 'google' && s.hasPassword
      ? menuItem({ label: t('Change password'), iconName: 'lock', onClick: () => { close(); openChangePasswordDialog(s); } })
      : null,
    guest
      ? menuItem({ label: t('Sign in'), iconName: 'arrow-right', onClick: () => { close(); goToSignIn(null); } })
      : (s.authMode === 'iap' || s.authMode === 'google'
        ? menuItem({ label: t('Sign out'), iconName: 'logout', onClick: () => { close(); signOut(); } })
        : null)));
}

/** The session for display: guests have no name or e-mail, so they are labelled "Guest". */
function displaySession() {
  const s = session();
  return s.authMode === 'guest' ? { ...s, name: t('Guest'), email: '', picture: '' } : s;
}

/** Ends the session server-side, then performs a full navigation so no in-memory state survives. */
async function signOut() {
  const s = session();
  if (s.authMode === 'iap') {
    window.location.assign('/_gcp_iap/clear_login_cookie');
    return;
  }
  try {
    redirectingToSignIn = true; // a 401 here means the session already ended; no second redirect
    const res = await api.post('/api/v1/auth/logout', {});
    const target = res && res.data && res.data.redirect;
    // Same rules as the sign-in page (login.js isSameOriginPath): a path of this origin without control characters.
    const safe = typeof target === 'string' && target.startsWith('/') && !target.startsWith('//')
      && !target.includes('\\') && !/[\u0000-\u001f\u007f]/.test(target)
      && new URL(target, window.location.origin).origin === window.location.origin;
    window.location.replace(safe ? target : '/login?signed_out=1');
  } catch (err) {
    window.location.replace(err && err.status === 401 ? '/login?signed_out=1' : '/login?error=signout_partial');
  }
}

function authLabel(mode) {
  return { google: t('Google sign-in'), iap: t('Identity-Aware Proxy'), local: t('Local development') }[mode] || mode || '';
}

function switchLocale(locale) {
  store.locale = locale;
  savePrefs();
  setLocale(locale);
  buildShell();
  route();
}

/* ------------------------------------------------------------------ command palette */

/*
 * Search terms of the command palette beyond the visible labels (English and Korean, so either works in both
 * locales). They are matched only, never shown.
 */
const PALETTE_KEYWORDS = {
  overview: ['home', 'dashboard', 'summary', '홈', '대시보드', '요약', '현황'],
  'gemini-enterprise': ['ge', 'license', 'seat', 'adoption', 'agent', 'upload', '라이선스', '좌석', '도입', '에이전트', '업로드', '파일'],
  notebooklm: ['notebook', 'notebooklm', '노트북'],
  gateway: ['gateway', 'traffic', 'iap', 'egress', 'api call', '게이트웨이', '트래픽', '호출', '실패'],
  registry: ['registry', 'agent', 'a2a', 'mcp', '레지스트리', '에이전트'],
  deployments: ['deploy', 'runtime', 'agent engine', 'reasoning engine', 'cloud run', '배포', '런타임'],
  'model-armor': ['armor', 'safety', 'pii', 'dlp', 'jailbreak', 'prompt injection', 'filter', '보안', '필터', '차단', '검사', '탈옥'],
  models: ['model', 'models', 'token', 'tokens', 'usage', '모델', '토큰', '사용량'],
  finops: ['cost', 'costs', 'spend', 'billing', 'price', 'pricing', 'credit', 'finops', '비용', '지출', '청구', '단가', '가격', '크레딧', '환율'],
  chargeback: ['chargeback', 'allocation', 'invoice', 'budget', 'budgets', 'org unit', '정산', '배분', '청구', '예산', '부서'],
  users: ['user', 'users', 'people', 'access', 'member', '사용자', '사람', '구성원', '액세스', '권한'],
  antigravity: ['antigravity', 'cap', 'caps', 'limit', 'limits', 'quota', 'block', 'suspend', 'budget', 'group', 'groups', 'hard cap',
    '안티그래비티', '한도', '상한', '캡', '차단', '중지', '정지', '예산', '그룹', '하드캡', '통제'],
  wtu: ['wtu', 'pool', 'quota', 'refill', 'reset', 'gemini enterprise quota', '풀', '쿼터', '리필', '리셋', '주간 쿼터'],
  extensions: ['telemetry', 'log', 'logs', 'connector', 'bigquery', 'sink', '텔레메트리', '로그', '커넥터', '라우팅'],
  analyst: ['ai', 'analyst', 'ask', 'question', 'chat', '분석', '질문', '애널리스트'],
  settings: ['settings', 'config', 'configuration', 'preferences', '설정', '구성'],
};

/* Views and tabs that have their own address (pages read ?tab= / ?view= / sub-paths), with their own search terms. */
const PALETTE_SUBPAGES = [
  { route: 'antigravity', hash: '#/antigravity?tab=usage', label: 'Users & model costs', keywords: ['user cost', 'model cost', 'spend', 'usage', '사용자 비용', '모델 비용', '사용량', '지출'] },
  { route: 'antigravity', hash: '#/antigravity?tab=groups', label: 'Groups', keywords: ['group', 'groups', 'group cap', 'team', '그룹', '그룹 한도', '팀'] },
  { route: 'antigravity', hash: '#/antigravity?tab=projects', label: 'Project caps', keywords: ['project cap', 'project caps', 'hard cap', 'project budget', 'cap', 'caps', 'limit', '프로젝트 한도', '프로젝트 하드캡', '하드캡', '프로젝트 예산', '한도', '예산'] },
  { route: 'antigravity', hash: '#/antigravity?tab=review', label: 'Review & access', keywords: ['block', 'blocked', 'suspend', 'suspended', 'exception', 'review', 'restore', '차단', '중지', '정지', '예외', '검토', '복구'] },
  { route: 'antigravity', hash: '#/antigravity?tab=report', label: 'Monthly report', keywords: ['report', 'monthly', '리포트', '보고서', '월간'] },
  { route: 'antigravity', hash: '#/antigravity?tab=operations', label: 'Policy & operations', keywords: ['policy', 'operations', 'gate', 'audit', 'audit log', 'iam', 'deny', '정책', '운영', '게이트', '감사', '감사 로그'] },
  { route: 'gemini-enterprise', hash: '#/gemini-enterprise/features', label: 'Feature management', keywords: ['feature', 'features', 'model', 'toggle', '기능', '모델'] },
  { route: 'gemini-enterprise', hash: '#/gemini-enterprise/dev-tools', label: 'AI developer tools', keywords: ['developer', 'dev tools', 'code assist', 'antigravity model', '개발자', '개발 도구', '코드'] },
  { route: 'chargeback', hash: '#/chargeback', label: 'Monthly charges', keywords: ['charges', 'invoice', 'monthly', '월별 청구', '청구액', '청구'] },
  { route: 'chargeback', hash: '#/chargeback?view=budgets', label: 'Monthly budgets', keywords: ['budget', 'budgets', 'monthly budget', '예산', '월 예산', '월별 예산'] },
];

const SETTINGS_KEYWORDS = {
  general: ['general', 'name', 'brand', 'time zone', 'timezone', 'currency', '일반', '이름', '시간대', '타임존', '표준시', '통화'],
  access: ['access', 'account', 'admin', 'viewer', 'role', 'sso', '액세스', '계정', '관리자', '권한', '역할'],
  workspace: ['workspace', 'timezone', 'time zone', '타임존', '시간대', 'project', 'projects', 'data source', 'dataset', 'folder', 'organization', '워크스페이스', '프로젝트', '데이터 소스', '데이터세트', '조직'],
  modules: ['module', 'modules', 'enable', 'disable', '모듈'],
  models: ['model', 'catalog', 'price', '모델', '카탈로그', '단가'],
  ai: ['ai', 'gemini', 'analyst', 'engine', '엔진'],
  'data-collection': ['data collection', 'cost', 'billing export', 'sampling', 'retention', '데이터 수집', '비용', '청구 내보내기', '보존'],
  governance: ['governance', 'policy', 'cap', 'caps', 'limit', 'enforcement', 'iam deny', 'spend cap', '거버넌스', '정책', '한도', '집행', '차단'],
  chargeback: ['chargeback', 'month close', 'showback', 'allocation', 'invoice', '정산', '비용 정산', '월 마감', '배분', '청구'],
  about: ['about', 'version', 'build', '정보', '버전'],
};

/* Text the palette matches a query against: lower-case, plus a copy without spaces so "하드 캡" finds "하드캡". */
function paletteHaystack(parts) {
  const text = parts.filter(Boolean).join(' | ').toLowerCase();
  return { text, compact: text.replace(/\s+/g, '') };
}

/** Rank of an item for a lower-cased query (higher first); 0 when it does not match. Every word must match. */
function paletteScore(it, q) {
  const words = q.split(/\s+/).filter(Boolean);
  if (!words.length) return 1;
  const compactQ = q.replace(/\s+/g, '');
  if (!(words.every((w) => it.hay.text.includes(w)) || it.hay.compact.includes(compactQ))) return 0;
  const label = it.label.toLowerCase();
  if (label.startsWith(q)) return 4;
  if (label.includes(q)) return 3;
  return (it.keywords || []).some((k) => { const kk = k.toLowerCase(); return kk === q || kk.replace(/\s+/g, '') === compactQ; }) ? 2 : 1;
}

function paletteItems() {
  const visible = visibleRoutes();
  const visiblePaths = new Set(visible.map((r) => r.path));
  const items = visible.map((r) => ({ label: t(r.label), group: r.group ? t(r.group) : t('Navigation'), iconName: r.icon, keywords: PALETTE_KEYWORDS[r.path] || [], run: () => { window.location.hash = `#/${r.path}`; } }));
  PALETTE_SUBPAGES.filter((sp) => visiblePaths.has(sp.route)).forEach((sp) => {
    const parent = ROUTES.find((r) => r.path === sp.route);
    items.push({ label: `${t(parent.label)}: ${t(sp.label)}`, group: parent.group ? t(parent.group) : t('Navigation'), iconName: parent.icon, keywords: sp.keywords, run: () => { window.location.hash = sp.hash; } });
  });
  const settingsTabs = [['general', 'General'], ['access', 'Access control'], ['workspace', 'Workspace and data sources'], ['modules', 'Modules'], ['models', 'Model catalog'], ['ai', 'AI engine'], ['data-collection', 'Data collection and cost'], ['governance', 'Governance policy'], ['chargeback', 'Chargeback'], ['about', 'About']];
  settingsTabs.forEach(([id, label]) => items.push({ label: `${t('Settings')}: ${t(label)}`, group: t('Settings'), iconName: 'settings', keywords: SETTINGS_KEYWORDS[id] || [], run: () => { window.location.hash = `#/settings/${id}`; } }));
  if (isAdmin()) {
    items.push({ label: `${t('Add account')} (${t('Approved accounts')})`, group: t('Actions'), iconName: 'plus', run: () => openAccessDrawer() });
  }
  items.push({ label: t('Refresh data'), group: t('Actions'), iconName: 'refresh', run: () => renderPage(true) });
  items.push({ label: t('Use light theme'), group: t('Actions'), iconName: 'sun', run: () => applyTheme('light') });
  items.push({ label: t('Use dark theme'), group: t('Actions'), iconName: 'moon', run: () => applyTheme('dark') });
  items.push({ label: t('Follow system theme'), group: t('Actions'), iconName: 'monitor', run: () => applyTheme('system') });
  items.push({ label: getLocale() === 'ko' ? 'Switch to English' : '\ud55c\uad6d\uc5b4\ub85c \uc804\ud658', group: t('Actions'), iconName: 'globe', run: () => switchLocale(getLocale() === 'ko' ? 'en' : 'ko') });
  items.forEach((it) => { it.hay = paletteHaystack([it.label, it.group, ...(it.keywords || [])]); });
  return items;
}

function openPalette() {
  closePopover();
  document.querySelectorAll('dialog.drawer[open]').forEach((d) => d.close());
  if (document.querySelector('dialog.palette')) return;
  const input = h('input', { type: 'text', placeholder: t('Search pages, settings and actions'), 'aria-label': t('Command search'), autocomplete: 'off' });
  const list = h('div', { class: 'palette-list', role: 'listbox' });
  const all = paletteItems();
  let filtered = all;
  let sel = 0;
  const dialog = h('dialog', { class: 'palette', closedby: 'any', 'aria-label': t('Command palette') },
    h('div', { class: 'palette-input' }, icon('search', { size: 16 }), input, h('kbd', null, 'Esc')),
    list,
    h('div', { class: 'palette-footer' }, h('span', null, h('kbd', null, '\u2191'), ' ', h('kbd', null, '\u2193'), ' ', t('to navigate')), h('span', null, h('kbd', null, 'Enter'), ' ', t('to select'))));
  withExitMotion(dialog, 140);
  const render = () => {
    mount(list, filtered.length ? filtered.map((it, i) => {
      const row = h('div', { class: 'palette-item', role: 'option', 'aria-selected': i === sel ? 'true' : 'false', onclick: () => { dialog.close(); it.run(); } },
        h('span', { class: 'pi-icon' }, icon(it.iconName, { size: 15 })), h('span', null, it.label), h('span', { class: 'pi-group' }, it.group));
      row.addEventListener('mousemove', () => { if (sel !== i) { sel = i; render(); } });
      return row;
    }) : h('div', { class: 'table-empty' }, t('No matching commands')));
    const active = list.querySelector('[aria-selected="true"]');
    if (active) active.scrollIntoView({ block: 'nearest' });
  };
  input.addEventListener('input', () => {
    const q = input.value.trim().toLowerCase();
    filtered = q
      ? all.map((it, i) => ({ it, i, score: paletteScore(it, q) })).filter((x) => x.score > 0)
        .sort((a, b) => (b.score - a.score) || (a.i - b.i)).map((x) => x.it)
      : all;
    sel = 0;
    render();
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(filtered.length - 1, sel + 1); render(); }
    if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(0, sel - 1); render(); }
    if (e.key === 'Enter' && filtered[sel]) { e.preventDefault(); const it = filtered[sel]; dialog.close(); it.run(); }
  });
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    dialog.addEventListener('click', (e) => { if (e.target === dialog) dialog.close(); });
  }
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  render();
  dialog.showModal();
  input.focus();
}

/* Keyboard shortcuts (Linear / GitHub style): Ctrl/Cmd+K or / opens search, ? lists shortcuts, G then a letter
   jumps to a page. Ignored while typing in a field or when a dialog is open. */
const GO_KEYS = { o: 'overview', e: 'gemini-enterprise', n: 'notebooklm', w: 'gateway', r: 'registry', d: 'deployments', a: 'model-armor', m: 'models', f: 'finops', c: 'chargeback', u: 'users', g: 'antigravity', q: 'wtu', x: 'extensions', i: 'analyst', s: 'settings' };
let goPending = 0;

function isTypingTarget(el) {
  if (!el) return false;
  const tag = (el.tagName || '').toLowerCase();
  return tag === 'input' || tag === 'textarea' || tag === 'select' || el.isContentEditable;
}

function onGlobalKey(e) {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    openPalette();
    return;
  }
  if (e.metaKey || e.ctrlKey || e.altKey || isTypingTarget(e.target) || document.querySelector('dialog[open]')) return;
  if (e.key === '/') { e.preventDefault(); openPalette(); return; }
  if (e.key === '?') { e.preventDefault(); openShortcuts(); return; }
  const key = e.key.toLowerCase();
  if (goPending && Date.now() - goPending < 1200 && GO_KEYS[key]) {
    goPending = 0;
    const r = ROUTES.find((x) => x.path === GO_KEYS[key]);
    if (r && (!r.module || isModuleEnabled(r.module))) { e.preventDefault(); window.location.hash = `#/${r.path}`; }
    return;
  }
  goPending = key === 'g' ? Date.now() : 0;
}

function openShortcuts() {
  const mac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
  const keys = (...ks) => h('span', { class: 'kbd-row' }, ks.map((k) => h('kbd', null, k)));
  const row = (label, ...ks) => h('div', { class: 'shortcut-row' }, h('span', null, label), keys(...ks));
  const goRows = Object.entries(GO_KEYS)
    .map(([k, path]) => ROUTES.find((x) => x.path === path))
    .filter((r) => r && (!r.module || isModuleEnabled(r.module)))
    .map((r) => row(t(r.label), 'G', Object.keys(GO_KEYS).find((k) => GO_KEYS[k] === r.path).toUpperCase()));
  openModal({
    title: t('Keyboard shortcuts'),
    body: h('div', { class: 'shortcut-sheet' },
      h('div', { class: 'shortcut-group' },
        h('div', { class: 'shortcut-title' }, t('General')),
        row(t('Search and commands'), mac ? '\u2318' : 'Ctrl', 'K'),
        row(t('Search and commands'), '/'),
        row(t('Keyboard shortcuts'), '?'),
        row(t('Close'), 'Esc')),
      h('div', { class: 'shortcut-group' },
        h('div', { class: 'shortcut-title' }, t('Go to')),
        ...goRows)),
  });
}

/* ------------------------------------------------------------------ router */

/** Pages that show the personal widget board below their content (the Overview places its own board). */
const WIDGET_PAGES = new Set(['gemini-enterprise', 'notebooklm', 'gateway', 'registry', 'deployments', 'model-armor', 'models',
  'finops', 'users', 'antigravity']);

function parseHash() {
  const raw = window.location.hash.replace(/^#\/?/, '');
  const [pathPart, queryPart] = raw.split('?');
  const segs = pathPart.split('/').filter(Boolean).map((x) => {
    try { return decodeURIComponent(x); } catch (e) { return x; }
  });
  return { path: segs[0] || 'overview', params: segs.slice(1), query: new URLSearchParams(queryPart || '') };
}

function route() {
  const { path } = parseHash();
  let r = ROUTES.find((x) => x.path === path);
  if (!r || (r.module && !isModuleEnabled(r.module))) {
    r = visibleRoutes()[0] || ROUTES.find((x) => x.path === 'settings');
    if (window.location.hash !== `#/${r.path}`) {
      window.history.replaceState(null, '', `#/${r.path}`);
    }
  }
  current.route = r;
  if (shell.main) shell.main.scrollTop = 0;
  renderNav();
  renderCrumbs(r);
  updateRangeControl();
  renderModelButton();
  document.title = `${t(r.label)} \u00b7 ${productName()}`;
  renderPage();
}

async function renderPage(force = false) {
  const r = current.route;
  if (!r) return;
  if (current.controller) current.controller.abort();
  if (typeof current.cleanup === 'function') { try { current.cleanup(); } catch (e) { /* ignore */ } }
  current.cleanup = null;
  const controller = new AbortController();
  current.controller = controller;
  closePopover();
  document.querySelectorAll('dialog.drawer[open]').forEach((d) => d.close());
  const { params, query } = parseHash();
  const container = h('div', { class: 'page' });
  // Personal widgets live next to the page (not inside it), so page re-renders never remove them.
  const widgetsHost = h('div', { class: 'page-widgets' });
  mount(shell.content, h('div', { class: 'page-wrap' }, container, widgetsHost));
  setUpdated(`${t('Loading')}\u2026`);
  setLoading(true);
  const done = () => { if (current.controller === controller) setLoading(false); };
  try {
    const mod = await r.load();
    if (controller.signal.aborted) return;
    const ctx = {
      root: container,
      params,
      query,
      signal: controller.signal,
      refresh: force,
      navigate: (hash) => { window.location.hash = hash; },
      rerender: () => renderPage(),
      onBootChange: (patch) => applyBootPatch(patch),
      reloadBootstrap: () => reloadBootstrap(),
      refreshHealth: () => loadHealth(true),
    };
    current.cleanup = await mod.default(ctx);
    if (WIDGET_PAGES.has(r.path) && !params.length && !controller.signal.aborted) {
      const board = widgetBoard({ page: r.path, signal: controller.signal, navigate: ctx.navigate });
      if (board) mount(widgetsHost, board);
    }
    store.lastUpdated = new Date();
    setUpdated(t('Updated {time}', { time: fmt.time(store.lastUpdated.toISOString()) }));
    done();
  } catch (err) {
    if (isAbort(err)) return;
    done();
    if (err && err.code === 'password_change_required') return goToPasswordChange();
    setUpdated('');
    mount(container, errorState(err, { onRetry: () => renderPage() }));
  }
}

/** The last refresh time lives in the refresh button tooltip (the top bar stays text-free). */
/** Loading feedback: the progress bar runs and the refresh icon spins until the page has rendered. */
function setLoading(on) {
  if (!shell.topbar) return;
  shell.topbar.classList.toggle('is-loading', on);
  if (shell.refreshBtn) {
    shell.refreshBtn.classList.toggle('is-spinning', on);
    shell.refreshBtn.setAttribute('aria-busy', on ? 'true' : 'false');
  }
}

function setUpdated(text) {
  if (!shell.refreshBtn) return;
  shell.refreshBtn.title = text ? `${t('Refresh data')} \u00b7 ${text}` : t('Refresh data');
}

/** Settings pages call this after saving so the shell reflects new branding / modules. */
function applyBootPatch(patch) {
  if (!patch) return;
  Object.assign(store.boot, patch);
  if (patch.branding) applyAccent(patch.branding.accentColor);
  if (patch.workspace && patch.workspace.timezone) setTimezone(patch.workspace.timezone);
  if (patch.workspace && patch.workspace.today) syncRangeToToday();
  aiModels = null;
  buildShell();
  renderNav();
  if (current.route) { renderCrumbs(current.route); updateRangeControl(); }
}

export function reloadBootstrap() {
  return api.get('/api/v1/bootstrap').then((res) => {
    if (res && res.data && res.data.session && res.data.session.mustChangePassword) {
      goToPasswordChange();
      return res.data;
    }
    setCsrfToken(res.data.session && res.data.session.csrfToken);
    store.boot = res.data;
    applyBootPatch(res.data);
    return res.data;
  });
}

boot();
