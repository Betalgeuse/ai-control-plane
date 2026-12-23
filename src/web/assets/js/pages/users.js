/**
 * Users & Access: unified per-user activity across surfaces with IAM enforcement state.
 */
import { h, mount } from '../core/dom.js';
import { t } from '../core/i18n.js';
import { fmt, isNum, DASH } from '../core/format.js';
import { store, on, isAdmin, setRange } from '../core/state.js';
import {
  pageHeader, kpi, card, dataTable, chip, badge, banner, selectInput, segmented,
  progress, emptyState, dateRangeControl,
} from '../core/components.js';
import { proportionBar } from '../core/charts.js';
import {
  pageFlow, fetchRange, rangeText, surfaceMatrix, surfaceLegend, iamBadge, openUserDrawer, IAM_STATE_COLORS, IAM_STATE_LABELS,
  modelCostCell, costShareCell, filteredCostSummary, quotaCostCell, extractQuota, quotaMiniBar, policySourceBadges, meteringColumns, withMetering,
} from './_shared.js';
import { accessMembers } from './settings.js';
import { identityCell, isAgentIdentity } from './_accounts.js';

function userCostCell(row, ccy, costField) {
  return quotaCostCell(row, row.currency || ccy, { showSub: true, costField });
}

const SURFACES = [
  ['all', 'All surfaces'], ['gemini_enterprise', 'Gemini Enterprise'], ['notebooklm', 'Gemini Notebook'], ['antigravity', 'Antigravity'], ['agent_platform', 'Gemini Platform'],
];

const MODEL_SURFACE_LABELS = {
  antigravity: 'Antigravity',
  agent_platform: 'Gemini Platform',
};

function accountFlags(u) {
  const iam = u.iam || {};
  return { protected: iam.protected, protectedReason: iam.protectedReason, onLimit: iam.onLimit };
}

function userGroupsOf(u) {
  const raw = u && u.iam && Array.isArray(u.iam.groups) ? u.iam.groups : [];
  const out = [];
  const seen = new Set();
  raw.forEach((g) => {
    const id = typeof g === 'string' ? g.trim() : String((g && (g.id || g.name)) || '').trim();
    const label = typeof g === 'string' ? g.trim() : String((g && (g.name || g.id)) || '').trim();
    if (!id || seen.has(id)) return;
    seen.add(id);
    out.push({ id, label: label || id });
  });
  return out;
}

function userProjectsOf(u) {
  const iam = (u && u.iam) || {};
  const list = [
    ...(Array.isArray(u && u.projects) ? u.projects : []),
    ...(Array.isArray(iam.projects) ? iam.projects : []),
    ...(Array.isArray(iam.assignedProjects) ? iam.assignedProjects : []),
  ];
  const out = [];
  const seen = new Set();
  list.forEach((p) => {
    const id = typeof p === 'string' ? p.trim() : String((p && (p.project || p.id)) || '').trim();
    if (!id || seen.has(id)) return;
    seen.add(id);
    out.push(id);
  });
  return out;
}

export default async function render(ctx) {
  // Administrators add accounts from the Accounts card below (its "Add account" button); viewers cannot add any.
  const header = pageHeader({
    title: t('Users & Access'),
    desc: t('One view of every person using Gemini Enterprise, Gemini Notebook, Antigravity and Gemini Platform, with their models, costs and access enforcement state.'),
  });
  await pageFlow(ctx, {
    header,
    kpiCount: 5,
    blocks: 1,
    fetcher: () => fetchRange(ctx, '/api/v1/users'),
    render: (body, d) => renderPage(ctx, body, d),
  });
}

function renderPage(ctx, body, d) {
  const k = d.kpis || {};
  const users = d.users || [];
  // Service accounts are listed with their own filter and badge; no people figure of this page counts them.
  const accounts = d.serviceAccounts || [];
  const everyone = [...users, ...accounts];
  const ccy = d.currency || 'USD';
  const userModels = Array.isArray(d.userModels) ? d.userModels : [];
  let incTok = 0;
  let incVal = 0;
  let incBilled = 0;
  let hasIncBilled = false;
  let incWaived = 0;
  let ovTok = 0;
  let ovCost = 0;
  let anyWaived = false;
  let anyBilledReg = false;
  users.forEach((u) => {
    const q = extractQuota(u);
    if (!q) return;
    incTok += q.includedTokens;
    ovTok += q.overageTokens;
    if (q.hasIncluded) {
      if (q.excludeIncludedQuota) anyWaived = true;
      else anyBilledReg = true;
    }
    if (isNum(q.includedListValue)) incVal += q.includedListValue;
    if (isNum(q.includedBilledCost)) { incBilled += q.includedBilledCost; hasIncBilled = true; }
    if (isNum(q.includedWaivedCost)) incWaived += q.includedWaivedCost;
    if (isNum(q.overageCost)) ovCost += q.overageCost;
  });
  let costKpiMeta = t('{n} model records', { n: fmt.int(userModels.length) });
  let costKpiTip = null;
  let costKpiBar = null;
  if (incTok > 0) {
    const hasOv = ovTok > 0 || ovCost > 0;
    costKpiBar = quotaMiniBar({
      hasIncluded: true,
      hasOverage: hasOv,
      excludeIncludedQuota: anyWaived && !anyBilledReg,
      includedTokens: incTok,
      overageTokens: ovTok,
    }, ccy, { kpi: true });
    if (anyWaived && !anyBilledReg) {
      const savedVal = incWaived > 0 ? incWaived : incVal;
      if (hasOv) {
        costKpiMeta = savedVal > 0
          ? t('Included {tok} (~{saved} saved) \u00b7 Overage {ov}', {
            tok: fmt.compact(incTok),
            saved: fmt.currency(savedVal, ccy, { precise: true }),
            ov: fmt.currency(ovCost, ccy, { precise: true }),
          })
          : t('Included {tok} ({zero}) \u00b7 Overage {ov}', {
            tok: fmt.compact(incTok),
            zero: fmt.currency(0, ccy),
            ov: fmt.currency(ovCost, ccy, { precise: true }),
          });
      } else {
        costKpiMeta = savedVal > 0
          ? t('Regular {tok} ({zero} · ~{v} saved)', { tok: fmt.compact(incTok), zero: fmt.currency(0, ccy), v: fmt.currency(savedVal, ccy, { precise: true }) })
          : t('Regular {tok} ({zero})', { tok: fmt.compact(incTok), zero: fmt.currency(0, ccy) });
      }
      costKpiTip = t('Overage-only mode: seat-included Regular Quota is waived ({zero}) and shown separately. Only billable Overage is included in Estimated cost.', { zero: fmt.currency(0, ccy) });
    } else {
      if (hasOv) {
        costKpiMeta = hasIncBilled
          ? t('Regular {tok} ({inc}) \u00b7 Overage {ovTok} ({ov})', {
            tok: fmt.compact(incTok),
            inc: fmt.currency(incBilled, ccy, { precise: true }),
            ovTok: fmt.compact(ovTok),
            ov: fmt.currency(ovCost, ccy, { precise: true }),
          })
          : t('Regular {tok} \u00b7 Overage {ovTok}', { tok: fmt.compact(incTok), ovTok: fmt.compact(ovTok) });
      } else {
        costKpiMeta = hasIncBilled
          ? t('Regular {tok} ({v})', { tok: fmt.compact(incTok), v: fmt.currency(incBilled, ccy, { precise: true }) })
          : t('Regular {tok} \u00b7 billed', { tok: fmt.compact(incTok) });
      }
      costKpiTip = t('Bill-all mode (default): both Regular Quota and Overage tokens are billed at list price.');
    }
  }
  body.append(h('div', { class: 'kpi-grid' },
    kpi({ label: t('Active users'), value: fmt.int(k.activeUsers), tip: t('People with activity on at least one surface in the period.') }),
    kpi({ label: t('Antigravity users'), value: fmt.int(k.antigravityUsers) }),
    kpi({
      label: t('Estimated cost'),
      value: isNum(k.estimatedCost) ? fmt.currency(k.estimatedCost, ccy, { precise: true }) : DASH,
      meta: h('div', { class: 'cell-stack', style: 'width:100%' }, h('span', null, costKpiMeta), costKpiBar,
        accounts.length ? h('span', { class: 'cell-sub' }, t('Plus {n} service accounts: {v}', { n: fmt.int(accounts.length), v: fmt.currency(k.serviceAccountCost || 0, ccy) })) : null),
      tip: costKpiTip,
      onClick: () => ctx.navigate('#/antigravity'),
    }),
    kpi({ label: t('Over cap'), value: fmt.int(k.overCap), meta: h('span', null, t('Against the active cap policy')), onClick: () => ctx.navigate('#/antigravity') }),
    kpi({ label: t('Enforceable coverage'), value: fmt.pct(k.enforceableCoverage), meta: isNum(k.enforceableCoverage) ? progress(k.enforceableCoverage, k.enforceableCoverage >= 0.8 ? 'success' : 'warning') : null, tip: t('Share of users whose access can be safely controlled through individual project bindings.') })));

  if (isAdmin()) {
    body.append(accessMembers({ signal: ctx.signal, rerender: ctx.rerender, hideMethods: true }, true));
  }

  if (d.iamAvailable === false) {
    body.append(banner({ tone: 'warning', title: t('IAM state unavailable'), text: t('The project IAM policy could not be read, so enforcement states are shown as Unknown. Grant the control plane identity resourcemanager.projects.getIamPolicy.') }));
  }

  const effectiveState = (u) => ((u.iam && u.iam.aiBlocked && u.iam.aiBlocked.active) ? 'ALL_AI_BLOCKED' : ((u.iam && u.iam.state) || 'UNKNOWN'));
  const counts = {};
  users.forEach((u) => { const s = effectiveState(u); counts[s] = (counts[s] || 0) + 1; });
  const stateDefs = [
    ...Object.keys(IAM_STATE_LABELS).map((s) => ({
      key: s,
      label: s === 'BLOCKED_BY_ADMIN' ? t('Antigravity blocked') : t(IAM_STATE_LABELS[s]),
      color: IAM_STATE_COLORS[s],
    })),
    { key: 'ALL_AI_BLOCKED', label: t('All AI blocked'), color: IAM_STATE_COLORS.BLOCKED_BY_ADMIN },
  ];
  const segments = stateDefs.map((d0) => ({ label: d0.label, value: counts[d0.key] || 0, color: d0.color }));
  body.append(card({
    title: t('Access enforcement states'), subtitle: t('Classification of each user against the project IAM policy'),
    body: Array.isArray(d.users) ? h('div', null,
      proportionBar(segments),
      h('div', { class: 'state-legend' }, segments.map((sg) => {
        const sw = h('span', { class: 'swatch round' });
        sw.style.setProperty('background', sg.color);
        return h('div', { class: 'sl-row' }, sw, h('span', null, sg.label), h('strong', null, fmt.int(sg.value)));
      }))) : emptyState({ icon: 'alert-triangle', tone: 'warning', compact: true, title: t('User list unavailable'), body: t('None of the user activity sources could be read. See the data source notices above.') }),
  }));

  if (d.noIdentity) {
    const note = banner({
      tone: 'info',
      title: t('No identity: {v} \u00b7 {n} requests', { v: isNum(d.noIdentity.cost) ? fmt.currency(d.noIdentity.cost, ccy) : DASH, n: fmt.int(d.noIdentity.requests) }),
      text: t('These calls name no person or service account (for example API keys), so no personal cap can stop them. Use the project cap to limit them.'),
    });
    note.setAttribute('data-testid', 'no-identity');
    body.append(note);
  }

  const filters = { view: 'users', type: 'all', surface: 'all', state: 'all', group: 'all', project: 'all', modelUser: 'all', modelName: 'all', modelSurface: 'all' };
  const chipsBar = h('div', { class: 'table-toolbar' });
  const chips = h('div', { class: 'chips' });
  chipsBar.append(h('div', { class: 'left' }, chips));
  const tableHost = h('div');
  const renderChips = () => mount(chips, SURFACES.map(([v, l]) => chip(t(l), { pressed: filters.surface === v, onClick: () => { filters.surface = v; renderChips(); renderView(); } })));

  const normEmail = (e) => String(e || '').trim().toLowerCase();
  const groupMap = new Map();
  const projectSet = new Set();
  const userByEmail = new Map();
  everyone.forEach((u) => {
    const key = normEmail(u.email);
    if (key) userByEmail.set(key, u);
    userGroupsOf(u).forEach((g) => { if (!groupMap.has(g.id)) groupMap.set(g.id, g.label); });
    userProjectsOf(u).forEach((p) => projectSet.add(p));
  });
  const distinctGroups = [...groupMap.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const distinctProjects = [...projectSet].sort();
  const matchesGroupProject = (u) => {
    if (filters.group !== 'all' && !userGroupsOf(u).some((g) => g.id === filters.group)) return false;
    if (filters.project !== 'all' && !userProjectsOf(u).includes(filters.project)) return false;
    return true;
  };
  const listed = () => (filters.type === 'people' ? users : (filters.type === 'accounts' ? accounts : everyone));
  const typeSel = () => (accounts.length ? selectInput([
    { value: 'all', label: t('People and service accounts') },
    { value: 'people', label: t('People ({n})', { n: fmt.int(users.length) }) },
    { value: 'accounts', label: t('Service accounts ({n})', { n: fmt.int(accounts.length) }) },
  ], filters.type, (v) => { filters.type = v; renderView(); }, { 'aria-label': t('Filter by type') }) : null);
  const activeRangeOpt = () => ({ start: store.range.start, end: store.range.end, key: store.range.preset });

  const distinctEmails = Array.from(new Set(userModels.map((r) => r.email).filter(Boolean))).sort();
  const distinctModels = Array.from(new Set(userModels.map((r) => r.model).filter(Boolean))).sort();
  const distinctSurfaces = Array.from(new Set(userModels.map((r) => r.surface).filter(Boolean))).sort();

  const renderView = () => {
    chipsBar.hidden = filters.view !== 'users';
    if (filters.view === 'models') {
      const shownEmails = new Set(listed().map((u) => normEmail(u.email)).filter(Boolean));
      const filterUserKey = filters.modelUser !== 'all' ? normEmail(filters.modelUser) : 'all';
      const mRows = userModels.filter((r) => {
        const rk = normEmail(r.email);
        if (filters.type !== 'all' && !shownEmails.has(rk)) return false;
        if (filterUserKey !== 'all' && rk !== filterUserKey) return false;
        if (filters.modelName !== 'all' && r.model !== filters.modelName) return false;
        if (filters.modelSurface !== 'all' && r.surface !== filters.modelSurface) return false;
        if (filters.group !== 'all' || filters.project !== 'all') {
          const u = rk ? userByEmail.get(rk) : null;
          if (!u || !matchesGroupProject(u)) return false;
        }
        return true;
      });
      const toolbarItems = [
        typeSel(),
        selectInput(
          [{ value: 'all', label: t('All users') }, ...distinctEmails.map((em) => ({ value: em, label: em }))],
          filters.modelUser, (v) => { filters.modelUser = v; renderView(); }, { 'aria-label': t('Filter by user') }),
        selectInput(
          [{ value: 'all', label: t('All models') }, ...distinctModels.map((m) => ({ value: m, label: m }))],
          filters.modelName, (v) => { filters.modelName = v; renderView(); }, { 'aria-label': t('Filter by model') }),
      ];
      if (distinctSurfaces.length > 1) {
        toolbarItems.push(selectInput(
          [{ value: 'all', label: t('All surfaces') }, ...distinctSurfaces.map((s0) => ({ value: s0, label: t(MODEL_SURFACE_LABELS[s0] || s0) }))],
          filters.modelSurface, (v) => { filters.modelSurface = v; renderView(); }, { 'aria-label': t('Filter by surface') }));
      }
      if (distinctGroups.length) {
        toolbarItems.push(selectInput(
          [{ value: 'all', label: t('All groups') }, ...distinctGroups.map(([id, label]) => ({ value: id, label }))],
          filters.group, (v) => { filters.group = v; renderView(); }, { 'aria-label': t('Filter by group') }));
      }
      if (distinctProjects.length > 1) {
        toolbarItems.push(selectInput(
          [{ value: 'all', label: t('All projects') }, ...distinctProjects.map((p) => ({ value: p, label: p }))],
          filters.project, (v) => { filters.project = v; renderView(); }, { 'aria-label': t('Filter by project') }));
      }
      mount(tableHost,
        filteredCostSummary(mRows, ccy),
        dataTable({
          columns: [
            {
              key: 'email', label: t('User'),
              render: (r) => {
                const u = userByEmail.get(normEmail(r.email));
                return identityCell(u ? { ...u, ...accountFlags(u) } : r);
              },
            },
            { key: 'surface', label: t('Surface'), render: (r) => badge(t(MODEL_SURFACE_LABELS[r.surface] || r.surface || ''), r.surface === 'antigravity' ? 'accent' : 'info', { size: 'sm' }), value: (r) => r.surface || '' },
            { key: 'model', label: t('Model'), render: (r) => h('span', { class: 'cell-mono' }, r.model || DASH), value: (r) => r.model || '' },
            { key: 'requests', label: t('Requests'), align: 'num', format: fmt.int },
            { key: 'promptTokens', label: t('Input tokens'), align: 'num', format: fmt.compact, csv: (r) => (isNum(r.promptTokens) ? r.promptTokens : '') },
            { key: 'cachedTokens', label: t('From cache'), align: 'num', format: fmt.compact, csv: (r) => (isNum(r.cachedTokens) ? r.cachedTokens : '') },
            { key: 'outputTokens', label: t('Output tokens'), align: 'num', format: fmt.compact, csv: (r) => (isNum(r.outputTokens) ? r.outputTokens : '') },
            { key: 'tokens', label: t('Total tokens'), align: 'num', render: (r) => (isNum(r.tokens) ? h('span', { class: 'fw-600' }, fmt.compact(r.tokens)) : h('span', { class: 'text-muted' }, DASH)), value: (r) => r.tokens, csv: (r) => (isNum(r.tokens) ? r.tokens : '') },
            { key: 'cost', label: t('Estimated cost'), align: 'num', render: (r) => userCostCell(r, ccy, 'cost'), value: (r) => r.cost, csv: (r) => (isNum(r.cost) ? r.cost : '') },
            { key: 'costShare', label: t('Cost share'), align: 'num', render: (r) => costShareCell(r.costShare), value: (r) => r.costShare, csv: (r) => (isNum(r.costShare) ? r.costShare : '') },
            ...meteringColumns(mRows),
          ],
          rows: mRows, pageSize: 15, exportName: 'users-by-model', initialSort: { key: 'cost', dir: 'desc' },
          toolbar: h('div', { class: 'row wrap' }, ...toolbarItems.filter(Boolean)),
          emptyText: t('No per-user model usage was recorded in this window.'),
          onRowClick: (r) => r.uid && !isAgentIdentity(r.email) && openUserDrawer(r.uid, { email: r.email, range: activeRangeOpt(), onChanged: () => ctx.rerender() }),
        }));
      return;
    }
    const rows = listed().filter((u) => (filters.surface === 'all' || (u.surfaces || []).includes(filters.surface))
      && (filters.state === 'all' || effectiveState(u) === filters.state)
      && matchesGroupProject(u));
    const userToolbarItems = [
      typeSel(),
      selectInput(
        [{ value: 'all', label: t('All access states') }, ...stateDefs.map((d0) => ({ value: d0.key, label: d0.label }))],
        filters.state, (v) => { filters.state = v; renderView(); }, { 'aria-label': t('Access state') }),
      distinctGroups.length ? selectInput(
        [{ value: 'all', label: t('All groups') }, ...distinctGroups.map(([id, label]) => ({ value: id, label }))],
        filters.group, (v) => { filters.group = v; renderView(); }, { 'aria-label': t('Filter by group') }) : null,
      distinctProjects.length > 1 ? selectInput(
        [{ value: 'all', label: t('All projects') }, ...distinctProjects.map((p) => ({ value: p, label: p }))],
        filters.project, (v) => { filters.project = v; renderView(); }, { 'aria-label': t('Filter by project') }) : null,
    ].filter(Boolean);
    mount(tableHost, dataTable({
      columns: [
        {
          key: 'email', label: t('User'),
          render: (u) => {
            const grps = userGroupsOf(u);
            const sub = grps.length
              ? `${grps.slice(0, 2).map((g) => g.label).join(' \u00b7 ')}${grps.length > 2 ? ` +${grps.length - 2}` : ''}`
              : null;
            return identityCell({ ...u, ...accountFlags(u) }, sub);
          },
        },
        { key: 'surfaces', label: t('Surfaces'), title: surfaceLegend(), sortable: false, render: (u) => surfaceMatrix(u.surfaces), csv: (u) => (u.surfaces || []).join('|') },
        {
          key: 'models', label: t('Models & cost'), sortable: false,
          render: (u) => modelCostCell(u.byModel, u.currency || ccy),
          value: (u) => (u.models || []).join(' '),
          csv: (u) => (u.byModel || []).map((m) => `${m.model}:${isNum(m.cost) ? m.cost : m.requests}`).join('|'),
        },
        {
          key: 'estimatedCost', label: t('Estimated cost'), align: 'num',
          render: (u) => withMetering(userCostCell(u, ccy, 'estimatedCost'), u),
          value: (u) => u.estimatedCost,
          csv: (u) => (isNum(u.estimatedCost) ? u.estimatedCost : ''),
        },
        ...meteringColumns(rows, { exportOnly: true }),
        { key: 'gePrompts', label: t('GE prompts'), align: 'num', format: fmt.int },
        { key: 'agentCalls', label: t('Agent calls'), align: 'num', format: fmt.int },
        { key: 'antigravityTokens', label: t('AG tokens'), align: 'num', format: fmt.compact },
        { key: 'agentPlatformCalls', label: t('Gemini Platform calls'), align: 'num', format: fmt.int },
        {
          key: 'iam', label: t('IAM / AI status'),
          render: (u) => {
            const ps = policySourceBadges(u.iam, { compact: true });
            return ps
              ? h('div', { class: 'status-cell' }, iamBadge(u.iam, { surfaceContext: 'users' }), ps)
              : iamBadge(u.iam, { surfaceContext: 'users' });
          },
          value: (u) => effectiveState(u), csv: (u) => effectiveState(u),
        },
        { key: 'lastActive', label: t('Last active'), render: (u) => (u.lastActive ? fmt.relative(u.lastActive) : DASH), value: (u) => u.lastActive },
      ],
      rows: d.users === null ? null : rows, pageSize: 15, exportName: 'users-access', initialSort: { key: 'estimatedCost', dir: 'desc' },
      toolbar: userToolbarItems.length > 1 ? h('div', { class: 'row wrap' }, ...userToolbarItems) : userToolbarItems[0],
      emptyText: t('No users match the selected filters.'),
      onRowClick: (u) => u && u.uid && !isAgentIdentity(u.email) && openUserDrawer(u.uid, { email: u.email, range: activeRangeOpt(), onChanged: () => ctx.rerender() }),
    }));
  };
  const viewToggle = segmented(
    [{ value: 'users', label: t('By user') }, { value: 'models', label: t('By user & model') }],
    'users', (v) => { filters.view = v; renderView(); }, { label: t('View by') });
  renderChips();
  renderView();
  body.append(card({
    title: t('Users'),
    subtitle: rangeText(),
    actions: viewToggle,
    flush: true,
    body: h('div', null, chipsBar, tableHost),
    source: t('Audit logs, Gemini Enterprise logs, Antigravity inference logs, project IAM policy'),
  }));
  return null;
}
