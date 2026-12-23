/**
 * Overview: cross-module governance posture.
 *
 * Layout (top to bottom):
 *   1. Hero band: live status, period and the page actions (Add widget, AI Analyst).
 *   2. Eight headline KPI cards (count-up values, sparklines, deltas).
 *   3. AI budget & cap governance: budget ring gauges, access shield (user wall), period spend strip and a
 *      multi-axis explorer (project / user / model x cost / tokens / requests x bar / line / area).
 *   4. Usage & cost trends, security / agents / activity, governance actions and data source health.
 *   5. Personal Telemetry Extensions widgets (only when pinned).
 */
import { h, s, append, mount } from '../core/dom.js';
import { icon } from '../core/icons.js';
import { t } from '../core/i18n.js';
import { fmt, isNum, DASH, initials } from '../core/format.js';
import { api, isAbort } from '../core/api.js';
import { store, isModuleEnabled, rangeParams } from '../core/state.js';
import { kpi, kpiSkeleton, card, badge, button, segmented, dataTable, statusBadge, userCell, emptyState, errorState, skeleton, warningsNotice, load } from '../core/components.js';
import { serverText } from '../core/messages.js';
import { lineChart, barChart, donutChart, fromTimeline, TONES, colorAt } from '../core/charts.js';
import { countUpText, reveal, REDUCED_MOTION } from '../core/motion.js';
import { fetchRange, rangeText, deltaOf, chartCard, mountCharts, openUserDrawer, actionCell } from './_shared.js';
import { widgetBoard } from '../core/widgets.js';

export default async function render(ctx) {
  // Personal widgets board lives at the bottom and stays hidden until at least one widget is pinned.
  const board = widgetBoard({ page: 'overview', signal: ctx.signal, navigate: ctx.navigate, hideWhenEmpty: true });
  const actions = [
    board ? button({
      label: t('Add widget'),
      icon: 'plus',
      variant: 'secondary',
      title: t('Add a Telemetry Extensions widget to the bottom of Overview'),
      onClick: () => board.openPicker(),
    }) : null,
    isModuleEnabled('analyst') ? button({ label: t('Ask AI Analyst'), icon: 'spark', variant: 'primary', onClick: () => ctx.navigate('#/analyst') }) : null,
  ].filter(Boolean);

  const header = h('header', { class: 'ov-hero' },
    h('span', { class: 'ov-hero-orb a', 'aria-hidden': 'true' }),
    h('span', { class: 'ov-hero-orb b', 'aria-hidden': 'true' }),
    h('div', { class: 'ov-hero-main' },
      h('div', { class: 'ov-hero-eyebrow' },
        h('span', { class: 'ov-live-dot', 'aria-hidden': 'true' }),
        t('Live AI governance'),
        h('span', { class: 'ov-hero-sep' }, '\u00b7'),
        h('span', { class: 'ov-hero-range' }, rangeText())),
      h('h1', { class: 'ov-hero-title' }, t('Overview')),
      h('p', { class: 'ov-hero-desc' }, t('Governance posture across Gemini Enterprise, Gemini Platform, models and cloud spend.'))),
    actions.length ? h('div', { class: 'ov-hero-actions' }, ...actions) : null);

  // Progressive rendering: KPI and chart skeletons appear at once, the budget & cap governance panel loads from its
  // own endpoints in parallel (it never waits for the summary), and each part fills in as its data arrives.
  const nav = (hash) => () => ctx.navigate(hash);
  const kpiCount = 6 + (isModuleEnabled('notebooklm') ? 1 : 0) + (isModuleEnabled('antigravity') ? 1 : 0);
  const body = h('div', { class: 'stack-lg' });
  const kpiHost = h('div', { class: 'ov-kpis', 'aria-busy': 'true' }, Array.from({ length: kpiCount }, kpiSkeleton));
  const restHost = h('div', { class: 'stack-lg', 'aria-busy': 'true' }, overviewRestSkeleton());
  mount(ctx.root, header, body);
  append(body, [kpiHost, isModuleEnabled('antigravity') ? governanceCenter(ctx, nav) : null, restHost]);
  try {
    const res = await fetchRange(ctx, '/api/v1/overview/summary');
    if (ctx.signal.aborted) return null;
    const notice = warningsNotice(res.meta && res.meta.warnings);
    if (notice) body.prepend(notice);
    return renderOverview(ctx, { kpiHost, restHost }, res.data || {}, board);
  } catch (err) {
    if (isAbort(err) || ctx.signal.aborted) return null;
    kpiHost.remove();
    mount(restHost, card({ body: errorState(err, { onRetry: () => ctx.rerender() }) }));
    restHost.removeAttribute('aria-busy');
    return null;
  }
}

/** Placeholder with the same grid as the final trend and activity rows, so nothing shifts when data lands. */
function overviewRestSkeleton() {
  const block = (span, height) => {
    const c = card({ title: h('span', { class: ['skeleton', 'skeleton-line', 'skel-title'] }), body: skeleton('block', height) });
    c.classList.add(`span-${span}`);
    return c;
  };
  return [
    h('div', { class: 'grid' }, block(7, 250), block(5, 250)),
    h('div', { class: 'grid' }, block(4, 220), block(4, 220), block(4, 220)),
  ];
}

function sumSeries(timeline) {
  if (!timeline || !timeline.series) return [];
  const n = (timeline.buckets || []).length;
  const out = new Array(n).fill(0);
  timeline.series.forEach((sr) => (sr.values || []).forEach((v, i) => { out[i] += isNum(v) ? v : 0; }));
  return out;
}

function seriesValues(timeline, key) {
  const sr = timeline && (timeline.series || []).find((x) => x.key === key);
  return sr ? sr.values : [];
}

function sectionHead(title, desc, extra) {
  return h('div', { class: 'ov-section-head' },
    h('div', { class: 'ov-section-text' },
      h('h2', { class: 'ov-section-title' }, title),
      desc ? h('p', { class: 'ov-section-desc' }, desc) : null),
    extra || null);
}

function renderOverview(ctx, hosts, raw, board) {
  const d = raw || {};
  const { kpiHost, restHost } = hosts;
  const body = restHost;
  mount(restHost);
  restHost.removeAttribute('aria-busy');
  const k = d.kpis || {};
  const spend = k.aiSpend || {};
  const ccy = spend.currency || 'USD';
  const lic = k.licenses || {};
  const agents = k.agents || {};
  const nav = (hash) => () => ctx.navigate(hash);

  const kpis = h('div', { class: 'ov-kpis' },
    kpi({
      icon: 'users', tone: 'blue',
      label: t('Active users (Gemini Enterprise)'), value: fmt.int(k.activeUsers && k.activeUsers.value), delta: deltaOf(k.activeUsers),
      disabled: k.activeUsers && k.activeUsers.disabled,
      meta: isNum(lic.purchased)
        ? h('span', null, t('{a} of {p} seats assigned', { a: fmt.int(lic.assigned), p: fmt.int(lic.purchased) }))
        : h('span', null, t('Gemini Enterprise')),
      tip: t('Distinct people who submitted prompts or used agents in Gemini Enterprise during the period. For all AI services (including Gemini Platform and Antigravity), see Users & Access.'),
      onClick: nav('#/gemini-enterprise'),
    }),
    kpi({
      icon: 'message', tone: 'indigo',
      label: t('Prompts'), value: fmt.int(k.prompts && k.prompts.value), delta: deltaOf(k.prompts), disabled: k.prompts && k.prompts.disabled,
      tip: t('User prompts submitted in Gemini Enterprise, excluding internal system messages.'), onClick: nav('#/gemini-enterprise'),
    }),
    kpi({
      icon: 'layers', tone: 'violet',
      label: t('Model tokens'), value: fmt.compact(k.modelTokens && k.modelTokens.value), delta: deltaOf(k.modelTokens),
      disabled: k.modelTokens && k.modelTokens.disabled,
      meta: k.modelTokens && k.modelTokens.source ? h('span', null, k.modelTokens.source === 'monitoring' ? t('Cloud Monitoring') : (k.modelTokens.source === 'logs' ? t('Usage logs (Caps API)') : t('Billing export'))) : null,
      spark: sumSeries(d.tokenTrend), sparkColor: TONES.violet,
      tip: t('Input and output tokens consumed by all enabled models in the catalog.'), onClick: nav('#/models'),
    }),
    kpi({
      icon: 'dollar', tone: 'teal',
      label: spend.hasCredits ? t('AI and cloud spend (net)') : t('AI and cloud spend'),
      value: fmt.currency(spend.hasCredits ? spend.net : spend.gross, ccy, { compact: true }),
      delta: isNum(spend.previousNet) && isNum(spend.net) && spend.previousNet !== 0 ? (spend.net - spend.previousNet) / Math.abs(spend.previousNet) : null,
      goodWhen: 'down', disabled: spend.disabled,
      meta: spend.hasCredits ? h('span', null, t('{c} credits applied', { c: fmt.currency(spend.credits, ccy) })) : (spend.estimated ? h('span', null, t('Token-estimated')) : null),
      spark: seriesValues(d.spendTrend, spend.hasCredits ? 'net' : 'gross'), sparkColor: TONES.teal,
      tip: spend.estimated
        ? t('Estimated from observed token usage multiplied by official Google token prices, converted with the synced exchange rate.')
        : t('Billing export cost for the period. Net cost subtracts credits only when credit rows exist.'),
      onClick: nav('#/finops'),
    }),
    kpi({
      icon: 'shield', tone: 'rose',
      label: t('Model Armor blocks'), value: fmt.int(k.armorBlocks && k.armorBlocks.value), delta: deltaOf(k.armorBlocks), goodWhen: 'down',
      disabled: k.armorBlocks && k.armorBlocks.disabled,
      meta: k.armorBlocks && isNum(k.armorBlocks.operations) ? h('span', null, t('of {n} sanitize operations', { n: fmt.int(k.armorBlocks.operations) })) : null,
      spark: seriesValues(d.armorTrend, 'blocked'), sparkColor: TONES.danger,
      tip: t('Prompts and responses blocked by Model Armor policies.'), onClick: nav('#/model-armor'),
    }),
    kpi({
      icon: 'box', tone: 'amber',
      label: t('Registered agents'), value: fmt.int(agents.total), disabled: agents.disabled,
      meta: isNum(agents.deprecationCandidates) ? h('span', null, t('{n} deprecation candidates', { n: fmt.int(agents.deprecationCandidates) })) : null,
      tip: t('Agents registered in Agent Engine and Gemini Enterprise, plus agents observed in activity logs.'), onClick: nav('#/registry'),
    }),
    isModuleEnabled('notebooklm') ? kpi({
      icon: 'book', tone: 'sky',
      label: t('Gemini Notebook prompts'), value: fmt.int(k.notebooklmPrompts && k.notebooklmPrompts.value), delta: deltaOf(k.notebooklmPrompts),
      disabled: k.notebooklmPrompts && k.notebooklmPrompts.disabled, onClick: nav('#/notebooklm'),
    }) : null,
    isModuleEnabled('antigravity') ? kpi({
      icon: 'zap', tone: 'emerald',
      label: t('Antigravity tokens'), value: fmt.compact(k.antigravityTokens && k.antigravityTokens.value), delta: deltaOf(k.antigravityTokens),
      disabled: k.antigravityTokens && k.antigravityTokens.disabled,
      meta: k.antigravityTokens && isNum(k.antigravityTokens.users) ? h('span', null, t('{n} users', { n: fmt.int(k.antigravityTokens.users) })) : null,
      onClick: nav('#/antigravity'),
    }) : null);
  [...kpis.children].forEach((el, i) => reveal(el, i));
  kpiHost.replaceWith(kpis);

  body.append(sectionHead(t('Usage & cost trends'), t('Spend and token consumption across every connected project.')));
  const row1 = h('div', { class: 'grid' });
  const spendCard = chartCard({
    title: t('Spend trend'), subtitle: rangeText(),
    source: spend.estimated ? t('Token usage \u00d7 official pricing') : t('Cloud Billing export'),
    build: (host) => lineChart(host, {
      ...fromTimeline(d.spendTrend, { names: { gross: t('Gross cost'), net: t('Net cost') }, colors: { gross: TONES.info, net: TONES.teal } }),
      yFormat: (v) => fmt.currency(v, ccy, { compact: true }), valueFormat: (v) => fmt.currency(v, ccy), height: 250,
    }),
  });
  spendCard.classList.add('span-7');
  const tokenCard = chartCard({
    title: t('Token usage by model'), subtitle: rangeText(), source: k.modelTokens && k.modelTokens.source === 'monitoring' ? t('Cloud Monitoring') : (k.modelTokens && k.modelTokens.source === 'logs' ? t('Usage logs (Caps API)') : t('Cloud Billing export')),
    actions: button({ label: t('Models'), size: 'xs', variant: 'ghost', iconRight: 'arrow-right', onClick: nav('#/models') }),
    build: (host) => barChart(host, { ...fromTimeline(d.tokenTrend), stacked: true, height: 250, valueFormat: fmt.compact }),
  });
  tokenCard.classList.add('span-5');
  body.append(row1);
  mountCharts(row1, [spendCard, tokenCard]);
  [spendCard, tokenCard].forEach((c, i) => reveal(c, i));

  body.append(sectionHead(t('Security, agents & activity'), t('Model Armor verdicts, agent lifecycle and the most active people.')));
  const row2 = h('div', { class: 'grid' });
  const armorCard = chartCard({
    title: t('Security posture'), subtitle: t('Model Armor sanitize operations'), source: 'modelarmor_googleapis_com_sanitize_operations',
    build: (host) => {
      const tl = d.armorTrend;
      if (!tl) return;
      const ops = seriesValues(tl, 'operations');
      const blocked = seriesValues(tl, 'blocked');
      barChart(host, {
        buckets: tl.buckets, granularity: tl.granularity, stacked: true, integer: true, height: 220,
        series: [
          { key: 'allowed', name: t('Allowed'), values: ops.map((v, i) => Math.max(0, (v || 0) - (blocked[i] || 0))), color: TONES.neutral },
          { key: 'blocked', name: t('Blocked'), values: blocked, color: TONES.danger },
        ],
      });
    },
  });
  armorCard.classList.add('span-4');
  const agentCard = chartCard({
    title: t('Agent lifecycle'), subtitle: t('Based on last activity'),
    build: (host) => donutChart(host, {
      items: [
        { label: t('Active'), value: agents.active, color: TONES.success },
        { label: t('Idle'), value: agents.idle, color: TONES.warning },
        { label: t('Deprecation candidate'), value: agents.deprecationCandidates, color: TONES.danger },
      ],
      centerValue: fmt.int(agents.total), centerLabel: t('agents'), size: 150,
      emptyText: isNum(agents.total) ? undefined : t('Data source unavailable'),
    }),
  });
  agentCard.classList.add('span-4');
  const unavailableState = () => emptyState({ icon: 'alert-triangle', tone: 'warning', title: t('Data source unavailable'), body: t('See the data source notices above.'), compact: true });
  const usersCard = card({
    title: t('Most active users'), subtitle: rangeText(), flush: true,
    actions: button({ label: t('Users'), size: 'xs', variant: 'ghost', iconRight: 'arrow-right', onClick: nav('#/users') }),
    body: d.topUsers == null ? unavailableState() : (d.topUsers.length ? dataTable({
      columns: [
        { key: 'email', label: t('User'), render: (r) => userCell(r.email, isNum(r.antigravityTokens) && r.antigravityTokens > 0 ? `${t('AG tokens')} ${fmt.compact(r.antigravityTokens)}` : null, { compact: true }) },
        { key: 'prompts', label: t('Prompts'), align: 'num', format: fmt.int },
      ],
      rows: d.topUsers, searchable: false, pageSize: 6, initialSort: { key: 'prompts', dir: 'desc' },
      onRowClick: (r) => r.uid && openUserDrawer(r.uid, { email: r.email }),
    }) : emptyState({ icon: 'users', title: t('No user activity'), body: t('No user activity was recorded in this period.'), compact: true })),
  });
  usersCard.classList.add('span-4');
  body.append(row2);
  mountCharts(row2, [armorCard, agentCard, usersCard]);
  [armorCard, agentCard, usersCard].forEach((c, i) => reveal(c, i));

  const row3 = h('div', { class: 'grid' });
  const actionsCard = card({
    title: t('Recent governance actions'), subtitle: t('Administrative changes recorded in Cloud Logging'), flush: true,
    source: 'logs/agy-admin%2Fadmin_actions',
    body: d.recentActions == null ? unavailableState() : (d.recentActions.length ? dataTable({
      columns: [
        { key: 'time', label: t('Time'), render: (r) => fmt.dateTime(r.time), value: (r) => r.time },
        { key: 'actor', label: t('Actor'), render: (r) => h('span', { class: 'truncate', title: r.actor || '' }, r.actor || DASH) },
        { key: 'action', label: t('Action'), render: (r) => actionCell(r.action) },
        { key: 'target', label: t('Target'), wrap: true },
        { key: 'result', label: t('Result'), render: (r) => statusBadge(r.result, { size: 'sm' }) },
      ],
      rows: d.recentActions, searchable: false, pageSize: 6,
    }) : emptyState({ icon: 'sliders', title: t('No governance actions yet'), body: t('Cap enforcement, allow and disallow actions will appear here.'), compact: true })),
  });
  actionsCard.classList.add('span-8');
  const healthHost = h('div');
  const healthCard = card({ title: t('Data source health'), subtitle: t('Connectivity of the configured Google Cloud sources'), body: healthHost });
  healthCard.classList.add('span-4');
  append(row3, [actionsCard, healthCard]);
  [actionsCard, healthCard].forEach((c, i) => reveal(c, i));
  body.append(row3);
  if (board) body.append(board);
  load(healthHost, () => api.get('/api/v1/health', null, { signal: ctx.signal }), (res) => {
    const checks = res.data.checks || [];
    // Problems first and always visible; healthy sources collapse into one summary line.
    const issueStates = new Set(['warning', 'warn', 'error', 'fail', 'failed', 'degraded']);
    const isOk = (c) => !issueStates.has(String(c.status || '').toLowerCase());
    const row = (c) => h('div', { class: 'check-item' },
      statusBadge(c.status, { size: 'sm' }),
      h('div', { class: 'ci-text' }, h('div', null, t(c.label || c.id)), c.detail ? h('div', { class: 'ci-sub' }, serverText(c.detail)) : null));
    const bad = checks.filter((c) => !isOk(c));
    const good = checks.filter(isOk);
    append(healthHost, [
      h('div', { class: ['health-summary', bad.length ? 'has-issues' : 'all-ok'] },
        icon(bad.length ? 'alert-triangle' : 'check-circle', { size: 16 }),
        h('span', null, bad.length
          ? t('{n} sources need attention', { n: fmt.int(bad.length) })
          : t('No issues across {n} sources', { n: fmt.int(good.length) }))),
      bad.length ? h('div', { class: 'checklist' }, bad.map(row)) : null,
      good.length ? h('details', { class: 'health-more' },
        h('summary', null, t('Show {n} sources', { n: fmt.int(good.length) })),
        h('div', { class: 'checklist' }, good.map(row))) : null]);
  }, { skeletonKind: 'lines', signal: ctx.signal });
  return null;
}

/* ------------------------------------------------------------------ governance helpers */

function isBlockedUser(u) {
  const st = u && u.state;
  return st === 'CAPPED_BY_TOOL' || st === 'BLOCKED_BY_ADMIN' || st === 'ALL_AI_BLOCKED'
    || st === 'CAPPED' || st === 'BLOCKED' || st === 'ENFORCEABLE_CAPPED' || st === 'ENFORCEABLE_BLOCKED'
    || Boolean(u && u.aiBlocked && u.aiBlocked.active);
}

function effectiveUserCostCap(u, policy) {
  const userCaps = (u && (u.caps || u.effectiveCap)) || null;
  if (userCaps && isNum(userCaps.costCap) && userCaps.costCap > 0) return Number(userCaps.costCap);
  if (policy && isNum(policy.costCap) && policy.costCap > 0) return Number(policy.costCap);
  return 0;
}

function userCapPct(u, policy) {
  if (isNum(u && u.utilizationPct)) return u.utilizationPct;
  if (isNum(u && u.capUtilization)) return u.capUtilization * 100;
  if (isNum(u && u.capUsage)) return u.capUsage * 100;
  const effCost = effectiveUserCostCap(u, policy);
  if (effCost > 0 && isNum(u && u.estimatedCost)) return (u.estimatedCost / effCost) * 100;
  return null;
}

function userPosture(u, policy) {
  if (isBlockedUser(u)) return 'blocked';
  const pct = userCapPct(u, policy);
  if (u.overCap || (isNum(pct) && pct >= 80)) return 'near';
  if ((Number(u.tokens || 0) > 0) || (Number(u.requests || 0) > 0) || (Number(u.estimatedCost || 0) > 0)) return 'active';
  return 'idle';
}

const pctText = (p) => (p > 0 && p < 1 ? `${p.toFixed(1)}%` : `${Math.round(p)}%`);
const toneOf = (pct, over) => (over || pct >= 100 ? 'danger' : (pct >= 80 ? 'warn' : 'ok'));

/** 270-degree animated ring gauge. */
function ringGauge({ pct, tone, center, centerSub, unlimited }) {
  const size = 148;
  const r = 58;
  const svg = s('svg', { viewBox: `0 0 ${size} ${size}`, width: size, height: size, class: 'gv-ring-svg', 'aria-hidden': 'true' });
  const arc = (cls) => s('circle', { cx: size / 2, cy: size / 2, r, class: cls, pathLength: 100, fill: 'none' });
  const track = arc(['gv-ring-track', unlimited ? 'dashed' : '']);
  svg.append(track);
  let fill = null;
  if (!unlimited) {
    fill = arc(['gv-ring-fill', `tone-${tone}`]);
    svg.append(fill);
  }
  const target = unlimited ? 0 : Math.max(0, Math.min(100, pct));
  if (fill) {
    // 270-degree sweep: 75 of 100 units visible.
    const visible = 75 * (target / 100);
    fill.style.setProperty('stroke-dasharray', `${REDUCED_MOTION ? visible : 0} 100`);
    if (!REDUCED_MOTION) requestAnimationFrame(() => requestAnimationFrame(() => fill.style.setProperty('stroke-dasharray', `${visible} 100`)));
  }
  const centerEl = h('span', { class: 'gv-ring-value' });
  if (unlimited) centerEl.textContent = center; else countUpText(centerEl, center, { duration: 1100 });
  return h('div', { class: ['gv-ring', unlimited ? 'is-unlimited' : `tone-${tone}`, !unlimited && pct >= 100 ? 'is-over' : ''] },
    svg,
    h('div', { class: 'gv-ring-center' }, centerEl, h('span', { class: 'gv-ring-sub' }, centerSub)));
}

function moneyCount(text, cls) {
  const el = h('span', { class: cls });
  countUpText(el, text, { duration: 1000 });
  return el;
}

/* ------------------------------------------------------------------ AI budget & cap governance */

function governanceCenter(ctx, nav) {
  const root = h('section', { class: 'gv', 'aria-label': t('AI budget & cap governance') });
  const headRight = h('div', { class: 'gv-head-right' });
  const chipRow = h('div', { class: 'gv-chip-row' });
  const subtitle = h('p', { class: 'gv-sub' }, t('Budgets, caps and access enforced by the Caps API with IAM Deny v2'));
  const bodyHost = h('div', { class: 'gv-body' });

  root.append(
    h('div', { class: 'gv-head' },
      h('div', { class: 'gv-title-wrap' },
        h('span', { class: 'gv-emblem', 'aria-hidden': 'true' }, icon('shield-check', { size: 20 })),
        h('div', { class: 'gv-titles' },
          h('h2', { class: 'gv-title' }, t('AI budget & cap governance')),
          subtitle)),
      headRight),
    chipRow,
    bodyHost);

  const fetcher = async () => {
    const rp = rangeParams();
    const projParams = {};
    if (rp.start) projParams.start = rp.start;
    if (rp.end) projParams.end = rp.end;
    const [stRes, pcRes] = await Promise.allSettled([
      api.get('/api/v1/governance/antigravity/status', null, { signal: ctx.signal }),
      api.get('/api/v1/governance/antigravity/project-caps', projParams, { signal: ctx.signal }),
    ]);
    if (stRes.status === 'rejected' && pcRes.status === 'rejected') throw stRes.reason;
    return {
      data: {
        status: stRes.status === 'fulfilled' ? (stRes.value && stRes.value.data) || {} : null,
        projectCaps: pcRes.status === 'fulfilled' ? (pcRes.value && pcRes.value.data) || {} : null,
      },
    };
  };

  load(bodyHost, fetcher, (res) => {
    const payload = (res && res.data) || {};
    const st = payload.status || {};
    const pc = payload.projectCaps || {};
    const policy = st.policy || {};
    const totals = st.totals || {};
    const enf = st.enforcement || {};
    const ccy = pc.currency || policy.currency || 'USD';
    const users = Array.isArray(st.users) ? st.users : [];
    const usersKnown = payload.status !== null && Array.isArray(st.users);
    const userByEmail = new Map(users.map((u) => [String(u.email || '').toLowerCase(), u]));
    const projects = Array.isArray(pc.projects) ? pc.projects : [];
    const projById = new Map(projects.map((p) => [String(p.projectId || '').toLowerCase(), p]));
    const projSummary = pc.summary || {};
    const trends = weeklyRollup(pc.trends && Array.isArray(pc.trends.buckets) ? pc.trends : null);
    const groupsTotal = (st.groupsSummary && isNum(st.groupsSummary.total)) ? st.groupsSummary.total : 0;
    const defaultCostCap = isNum(policy.costCap) && policy.costCap > 0 ? Number(policy.costCap) : 0;
    const enfAuto = (enf.mode || policy.enforcementMode) === 'auto';
    const nextReset = policy.nextReset || (st.period && st.period.resetAt) || null;

    const statusKnown = payload.status !== null;
    const pcKnown = payload.projectCaps !== null;
    // ---- Header: status + policy chips
    const chip = (ic, text) => h('span', { class: 'gv-chip' }, icon(ic, { size: 13 }), h('span', null, text));
    const cappedProjects = projects.filter((p) => p && p.hasCap && isNum(p.amount) && p.amount > 0);
    mount(headRight,
      h('span', { class: ['gv-status', !statusKnown ? 'is-manual' : (enfAuto ? 'is-auto' : 'is-manual')] },
        h('span', { class: 'gv-status-dot', 'aria-hidden': 'true' }),
        !statusKnown ? t('Access state temporarily unavailable') : (enfAuto ? t('Auto-suspend active') : t('Manual review mode'))),
      button({ label: t('Manage caps'), size: 'sm', variant: 'primary', iconRight: 'arrow-right', onClick: nav('#/antigravity') }));
    mount(chipRow,
      chip('user', !statusKnown
        ? t('Data source unavailable')
        : (defaultCostCap > 0 ? t('Default cap {cap}/user', { cap: fmt.currency(defaultCostCap, ccy) }) : t('Default cap: Unlimited'))),
      groupsTotal > 0 ? chip('users', t('{n} groups', { n: fmt.int(groupsTotal) })) : null,
      chip('folder', !pcKnown
        ? t('Data source unavailable')
        : (cappedProjects.length ? t('{n} project caps', { n: fmt.int(cappedProjects.length) }) : t('No project caps'))),
      nextReset ? chip('clock', `${t('Next reset')} ${fmt.dateTime(nextReset)}`) : null);

    // ---- Aggregates
    let totalUserBudget = 0;
    let totalUserSpent = 0;
    let cappedUserCount = 0;
    let uniformDefaultCap = defaultCostCap > 0;
    const posture = { blocked: 0, near: 0, active: 0, idle: 0 };
    users.forEach((u) => {
      const uCap = effectiveUserCostCap(u, policy);
      if (uCap > 0) {
        totalUserBudget += uCap;
        cappedUserCount += 1;
        if (Math.abs(uCap - defaultCostCap) > 0.005) uniformDefaultCap = false;
      } else if (defaultCostCap > 0) {
        uniformDefaultCap = false;
      }
      totalUserSpent += isNum(u.estimatedCost) ? Number(u.estimatedCost) : 0;
      posture[userPosture(u, policy)] += 1;
    });
    if (isNum(totals.estimatedCost) && totals.estimatedCost > totalUserSpent) totalUserSpent = Number(totals.estimatedCost);

    const projMultiUnconverted = Boolean(projSummary.multiCurrency && !projSummary.fxConverted);
    const projByCcy = projSummary.totalsByCurrency && typeof projSummary.totalsByCurrency === 'object' ? projSummary.totalsByCurrency : null;
    const projBudget = isNum(projSummary.totalBudget) ? Number(projSummary.totalBudget)
      : (projMultiUnconverted ? 0 : cappedProjects.reduce((acc, p) => acc + Number(p.amount || 0), 0));
    const projSpent = isNum(projSummary.cappedSpent) ? Number(projSummary.cappedSpent)
      : (projMultiUnconverted ? 0 : cappedProjects.reduce((acc, p) => acc + (isNum(p.spent) ? Number(p.spent) : 0), 0));
    const projPaused = Number(projSummary.paused || 0);
    const projTotal = Number(projSummary.total || projects.length || 0);

    // ---- Panel A: budget gauges
    const gaugeBlock = ({
      title, ico, pct, over, remaining, spent, cap, caption, unlimited, unlimitedText, cta, multiCcyCaps,
    }) => {
      const tone = toneOf(pct, over);
      return h('div', { class: ['gv-gauge', unlimited || multiCcyCaps ? 'is-unlimited' : `tone-${tone}`] },
        h('div', { class: 'gv-gauge-head' }, icon(ico, { size: 14 }), h('span', null, title)),
        ringGauge({
          pct: unlimited || multiCcyCaps ? 0 : pct,
          tone: multiCcyCaps ? 'neutral' : tone,
          unlimited: unlimited || Boolean(multiCcyCaps),
          center: multiCcyCaps ? t('Multi') : (unlimited ? t('Unlimited') : pctText(pct)),
          centerSub: multiCcyCaps ? t('by currency') : (unlimited ? t('No cap set') : (over ? t('over cap') : t('used'))),
        }),
        multiCcyCaps
          ? h('div', { class: 'gv-gauge-facts' },
            h('div', { class: 'gv-gauge-main' }, h('span', { class: 'gv-gauge-k' }, t('Current spend')),
              moneyCount(multiCcyCaps.spentText, 'gv-gauge-v')),
            h('div', { class: 'gv-gauge-cap tabular' }, multiCcyCaps.capsText),
            h('div', { class: 'gv-gauge-caption' }, caption))
          : (unlimited
            ? h('div', { class: 'gv-gauge-facts' },
              h('div', { class: 'gv-gauge-main' }, h('span', { class: 'gv-gauge-k' }, t('Current spend')), moneyCount(fmt.currency(spent, ccy), 'gv-gauge-v')),
              h('div', { class: 'gv-gauge-cap' }, unlimitedText),
              cta || null)
            : h('div', { class: 'gv-gauge-facts' },
              h('div', { class: 'gv-gauge-main' },
                h('span', { class: 'gv-gauge-k' }, over ? t('Over by') : t('Remaining')),
                moneyCount(fmt.currency(Math.abs(remaining), ccy), ['gv-gauge-v', over ? 'is-danger' : ''])),
              h('div', { class: 'gv-gauge-cap tabular' }, `${fmt.currency(spent, ccy)} / ${fmt.currency(cap, ccy)}`),
              h('div', { class: 'gv-gauge-caption' }, caption))));
    };

    const projMultiCcyCaps = projMultiUnconverted && projByCcy ? (() => {
      const entries = Object.entries(projByCcy).sort(([a], [b]) => (a === ccy ? -1 : (b === ccy ? 1 : a.localeCompare(b))));
      const caps = entries.filter(([, v]) => v && isNum(v.budget) && v.budget > 0).map(([k, v]) => fmt.currency(v.budget, k));
      const spends = entries.filter(([, v]) => v && isNum(v.spent) && (v.spent > 0 || (isNum(v.capped) && v.capped > 0))).map(([k, v]) => fmt.currency(v.spent, k));
      return {
        spentText: isNum(projSummary.totalSpent) ? fmt.currency(projSummary.totalSpent, ccy) : (spends.join(' \u00b7 ') || DASH),
        capsText: caps.length ? t('Multi-currency caps: {caps}', { caps: caps.join(' + ') }) : t('Multi-currency workspace (FX rate unavailable)'),
      };
    })() : null;

    const userPct = totalUserBudget > 0 ? (totalUserSpent / totalUserBudget) * 100 : 0;
    const projPct = projBudget > 0 ? (projSpent / projBudget) * 100 : 0;
    const gauges = h('div', { class: 'gv-panel gv-gauges' },
      h('div', { class: 'gv-panel-head' },
        h('span', { class: 'gv-panel-title' }, t('Budget burn')),
        h('span', { class: 'gv-panel-hint' }, t('Current settlement period'))),
      h('div', { class: 'gv-gauge-row' },
        gaugeBlock({
          title: t('Per-user caps'), ico: 'user',
          pct: userPct, over: totalUserSpent > totalUserBudget && totalUserBudget > 0,
          remaining: totalUserBudget - totalUserSpent, spent: totalUserSpent, cap: totalUserBudget,
          caption: uniformDefaultCap && cappedUserCount > 0
            ? t('{n} users \u00d7 {cap}', { n: fmt.int(cappedUserCount), cap: fmt.currency(defaultCostCap, ccy) })
            : t('{n} capped users', { n: fmt.int(cappedUserCount) }),
          unlimited: totalUserBudget <= 0,
          unlimitedText: usersKnown
            ? t('No per-user cost cap \u00b7 {n} users tracked', { n: fmt.int(users.length) })
            : t('Access state temporarily unavailable'),
        }),
        gaugeBlock({
          title: t('Project hard caps'), ico: 'folder',
          pct: projPct, over: projSpent > projBudget && projBudget > 0,
          remaining: projBudget - projSpent,
          spent: projBudget > 0 ? projSpent : (trends ? Number(trends.totals.cost || 0) : Number(projSummary.totalSpent || 0)),
          cap: projBudget,
          multiCcyCaps: projMultiCcyCaps,
          caption: cappedProjects.length <= 2
            ? cappedProjects.map((p) => p.projectId).join(', ')
            : t('{capped} of {total} projects capped', { capped: fmt.int(cappedProjects.length), total: fmt.int(projTotal) }),
          unlimited: projBudget <= 0,
          unlimitedText: pcKnown
            ? t('{n} projects without a monthly hard cap', { n: fmt.int(projTotal) })
            : t('Data source unavailable'),
          cta: h('button', { type: 'button', class: 'gv-link', onclick: nav('#/antigravity') }, `${t('Set a project cap')} \u2192`),
        })));

    // ---- Panel B: access shield (user wall)
    const order = { blocked: 0, near: 1, active: 2, idle: 3 };
    const sorted = [...users].sort((a, b) => (order[userPosture(a, policy)] - order[userPosture(b, policy)])
      || (Number(b.estimatedCost || 0) - Number(a.estimatedCost || 0)));
    const MAX_TILES = 40;
    const roomy = sorted.length <= 12;
    const tiles = sorted.slice(0, MAX_TILES).map((u, i) => {
      const pos = userPosture(u, policy);
      const pct = userCapPct(u, policy);
      const ring = h('span', { class: 'gv-u-ring' }, h('span', { class: 'gv-u-face' }, initials(u.email || '?')));
      ring.style.setProperty('--p', String(isNum(pct) ? Math.max(0, Math.min(100, pct)) : (pos === 'active' ? 100 : 0)));
      const label = {
        blocked: t('Blocked'), near: t('Near cap'), active: t('Active'), idle: t('Inactive'),
      }[pos];
      const el = h('button', {
        type: 'button',
        class: ['gv-u', `is-${pos}`, roomy ? 'is-roomy' : ''],
        title: `${u.email} \u00b7 ${label}${isNum(pct) ? ` \u00b7 ${pctText(pct)}` : ''}${isNum(u.estimatedCost) ? ` \u00b7 ${fmt.currency(u.estimatedCost, ccy)}` : ''}`,
        'aria-label': `${u.email}: ${label}`,
        onclick: () => u.uid && openUserDrawer(u.uid, { email: u.email, scope: 'antigravity', onChanged: () => ctx.rerender() }),
      },
        h('span', { class: 'gv-u-avatar' }, ring, pos === 'blocked' ? h('span', { class: 'gv-u-lock', 'aria-hidden': 'true' }, icon('lock', { size: 10 })) : null),
        roomy ? h('span', { class: 'gv-u-name' }, String(u.email || '').split('@')[0]) : null,
        roomy ? h('span', { class: 'gv-u-meta tabular' }, pos === 'blocked' ? label : (isNum(pct) ? pctText(pct) : label)) : null);
      el.style.setProperty('--ui', String(Math.min(i, 30)));
      return el;
    });
    if (sorted.length > MAX_TILES) {
      tiles.push(h('button', { type: 'button', class: 'gv-u is-more', onclick: nav('#/antigravity'), title: t('View all users') },
        h('span', { class: 'gv-u-ring' }, h('span', { class: 'gv-u-face' }, `+${sorted.length - MAX_TILES}`))));
    }
    const blockedNum = h('span', { class: 'gv-shield-num' });
    countUpText(blockedNum, fmt.int(posture.blocked));
    const legend = (key, label, n) => h('span', { class: ['gv-leg', `is-${key}`] }, h('span', { class: 'gv-leg-dot' }), label, h('b', { class: 'tabular' }, fmt.int(n)));
    const lastRun = enf.lastRun || (enf.scheduler && enf.scheduler.lastRun) || null;
    const enfFact = (ic, k, v, tone) => h('div', { class: ['gv-enf', tone ? `tone-${tone}` : ''] },
      h('span', { class: 'gv-enf-ico', 'aria-hidden': 'true' }, icon(ic, { size: 13 })),
      h('span', { class: 'gv-enf-k' }, k),
      h('span', { class: 'gv-enf-v' }, v));
    const unknown = !usersKnown;
    const shield = h('div', { class: ['gv-panel', 'gv-shield', unknown ? 'is-unknown' : (posture.blocked > 0 ? 'has-blocked' : 'all-clear')] },
      h('div', { class: 'gv-panel-head' },
        h('span', { class: 'gv-panel-title' }, t('Access shield')),
        h('span', { class: 'gv-panel-hint' }, t('Click a person for details'))),
      h('div', { class: 'gv-shield-hero' },
        h('span', { class: 'gv-shield-badge', 'aria-hidden': 'true' }, icon(unknown ? 'alert-triangle' : (posture.blocked > 0 ? 'lock' : 'shield-check'), { size: 22 })),
        h('div', { class: 'gv-shield-text' },
          unknown
            ? h('div', { class: 'gv-shield-line' }, h('span', { class: 'gv-shield-unit is-strong' }, t('Access state temporarily unavailable')))
            : h('div', { class: 'gv-shield-line' }, blockedNum, h('span', { class: 'gv-shield-unit' }, t('people blocked'))),
          h('div', { class: 'gv-shield-desc' }, unknown
            ? t('The Caps API did not answer in time. Enforcement keeps running; refresh in a moment to see who is blocked.')
            : (posture.blocked > 0
              ? t('Blocked people cannot call Antigravity until the cap resets or an admin restores them.')
              : t('Everyone is within cap \u00b7 {n} people governed in real time', { n: fmt.int(users.length) }))),
          unknown ? h('div', null, button({ label: t('Retry'), icon: 'refresh', size: 'xs', onClick: () => ctx.rerender() })) : null)),
      tiles.length
        ? h('div', { class: 'gv-wall', role: 'list' }, ...tiles)
        : (unknown ? null : emptyState({ icon: 'users', compact: true, title: t('No governed users yet') })),
      unknown ? null : h('div', { class: 'gv-legend' },
        legend('blocked', t('Blocked'), posture.blocked),
        legend('near', t('Near cap (80%+)'), posture.near),
        legend('active', t('Active'), posture.active),
        legend('idle', t('Inactive'), posture.idle)),
      h('div', { class: 'gv-enf-row' },
        enfFact('zap', t('Enforcement'), enf.backend === 'notify_only' ? t('Notify only') : 'IAM Deny v2'),
        enfFact('refresh', t('Last enforcement run'), lastRun && lastRun.at ? fmt.relative(lastRun.at) : DASH,
          lastRun ? (lastRun.result === 'success' ? 'ok' : 'warn') : null),
        enfFact('clock', t('Automatic restore'), nextReset ? fmt.dateTime(nextReset) : t('When usage falls below the cap'))));

    // ---- Spend strip (synchronised with the explorer below)
    const tCost = trends ? Number(trends.totals.cost || 0) : totalUserSpent;
    const tTok = trends ? Number(trends.totals.tokens || 0) : Number(totals.tokens || 0);
    const tReqs = trends ? Number(trends.totals.requests || 0) : Number(totals.requests || 0);
    const cnt = (trends && trends.counts) || { projects: projects.length, users: users.length, models: 0 };
    const stat = (label, value, sub, main) => {
      const v = h('span', { class: ['gv-stat-v', main ? 'is-main' : ''] });
      countUpText(v, value);
      return h('div', { class: ['gv-stat', main ? 'is-main' : ''] },
        h('span', { class: 'gv-stat-k' }, label), v, sub ? h('span', { class: 'gv-stat-sub' }, sub) : null);
    };
    const strip = h('div', { class: 'gv-strip' },
      stat(t('Estimated AI spend'), fmt.currency(tCost, ccy), rangeText(), true),
      stat(t('Tokens'), fmt.compact(tTok), null),
      stat(t('Requests'), fmt.int(tReqs), null),
      stat(t('Projects'), fmt.int(cnt.projects), null),
      stat(t('Users'), fmt.int(cnt.users), null),
      stat(t('Models'), fmt.int(cnt.models), null));

    // ---- Explorer
    const explorer = buildExplorer({ ctx, trends, pc, ccy, policy, projById, userByEmail });

    // ---- Attention strip
    const attentionUsers = users
      .filter((u) => ['blocked', 'near'].includes(userPosture(u, policy)))
      .sort((a, b) => (isBlockedUser(b) ? 1 : 0) - (isBlockedUser(a) ? 1 : 0) || (Number(b.estimatedCost || 0) - Number(a.estimatedCost || 0)));
    const attentionProjects = projects.filter((p) => !p.lifted && (p.paused || p.state === 'warning'));
    let footerEl = null;
    if (attentionUsers.length || attentionProjects.length || projPaused) {
      const chips = [];
      attentionProjects.slice(0, 3).forEach((p) => {
        chips.push(h('button', { type: 'button', class: ['gv-alert-chip', p.paused ? 'danger' : 'warning'], onclick: nav('#/antigravity') },
          icon(p.paused ? 'lock' : 'alert-triangle', { size: 12 }),
          h('span', { class: 'truncate' }, p.projectId),
          h('b', { class: 'tabular' }, p.paused ? t('Paused') : pctText(p.utilizationPct || 0))));
      });
      attentionUsers.slice(0, 5).forEach((u) => {
        const blocked = isBlockedUser(u);
        const pct = userCapPct(u, policy);
        chips.push(h('button', {
          type: 'button',
          class: ['gv-alert-chip', blocked ? 'danger' : 'warning'],
          onclick: () => u.uid && openUserDrawer(u.uid, { email: u.email, scope: 'antigravity', onChanged: () => ctx.rerender() }),
        },
          icon(blocked ? 'lock' : 'alert-triangle', { size: 12 }),
          h('span', { class: 'truncate' }, u.email),
          isNum(pct) ? h('b', { class: 'tabular' }, pctText(pct)) : null));
      });
      footerEl = h('div', { class: 'gv-attention' }, h('span', { class: 'gv-attention-label' }, t('Needs attention')), h('div', { class: 'gv-attention-chips' }, chips));
    }

    mount(bodyHost,
      h('div', { class: 'gv-top' }, gauges, shield),
      strip,
      explorer,
      footerEl);
  }, { skeletonKind: 'chart', signal: ctx.signal });

  return root;
}

/* ------------------------------------------------------------------ multi-axis explorer */

/** Daily governance trends -> Monday-based weekly buckets when the header granularity is Weekly (totals unchanged). */
function weeklyRollup(trends) {
  if (!trends || store.granularity !== 'week' || trends.granularity === 'week') return trends;
  const keys = [];
  const map = trends.buckets.map((b) => {
    const d = new Date(`${b}T00:00:00Z`);
    if (Number.isNaN(d.getTime())) return -1;
    d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7));
    const wk = d.toISOString().slice(0, 10);
    let i = keys.indexOf(wk);
    if (i < 0) { keys.push(wk); i = keys.length - 1; }
    return i;
  });
  const roll = (arr) => {
    const out = new Array(keys.length).fill(0);
    (arr || []).forEach((v, i) => { if (map[i] >= 0) out[map[i]] += Number(v) || 0; });
    return out;
  };
  const dim = (list) => (list || []).map((it) => ({ ...it, cost: roll(it.cost), tokens: roll(it.tokens), requests: roll(it.requests) }));
  return { ...trends, buckets: keys, granularity: 'week', byProject: dim(trends.byProject), byUser: dim(trends.byUser), byModel: dim(trends.byModel) };
}

function buildExplorer({ ctx, trends, pc, ccy, policy, projById, userByEmail }) {
  const dimMap = {
    project: trends ? (trends.byProject || []) : [],
    user: trends ? (trends.byUser || []) : [],
    model: trends ? (trends.byModel || []) : [],
  };
  const st = {
    dim: dimMap.project.length ? 'project' : (dimMap.user.length ? 'user' : 'model'),
    metric: 'cost',
    style: 'stackedBar',
    selected: new Set(),
  };
  const root = h('div', { class: 'gv-explorer' });
  const toolbar = h('div', { class: 'gv-ex-toolbar' });
  const picker = h('div', { class: 'gv-ex-picker' });
  const chartPane = h('div', { class: 'gv-ex-chart' });
  const rankPane = h('div', { class: 'gv-ex-rank' });
  root.append(
    h('div', { class: 'gv-ex-head' },
      h('div', { class: 'gv-ex-titles' },
        h('span', { class: 'gv-panel-title' }, t('Usage explorer')),
        h('span', { class: 'gv-panel-hint' }, t('Slice spend by project, user or model and compare any items'))),
      toolbar),
    picker,
    h('div', { class: 'gv-ex-stage' }, chartPane, rankPane));

  const totalKey = (m) => (m === 'cost' ? 'totalCost' : (m === 'tokens' ? 'totalTokens' : 'totalRequests'));
  const fmtMetric = (v, m, compact = false) => {
    if (m === 'cost') return fmt.currency(v, ccy, compact ? { compact: true } : {});
    if (m === 'tokens') return fmt.compact(v);
    return fmt.int(v);
  };
  const shareText = (p) => (p >= 1 ? `${Math.round(p)}%` : `${p.toFixed(1)}%`);

  const draw = () => {
    mount(toolbar,
      segmented([
        { value: 'project', label: t('By project') },
        { value: 'user', label: t('By user') },
        { value: 'model', label: t('By model') },
      ], st.dim, (v) => { st.dim = v; st.selected.clear(); draw(); }, { label: t('Breakdown dimension') }),
      segmented([
        { value: 'cost', label: t('Cost') },
        { value: 'tokens', label: t('Tokens') },
        { value: 'requests', label: t('Requests') },
      ], st.metric, (v) => { st.metric = v; draw(); }, { label: t('Metric') }),
      segmented([
        { value: 'stackedBar', label: t('Stacked bar') },
        { value: 'line', label: t('Trend line') },
        { value: 'stackedArea', label: t('Stacked area') },
      ], st.style, (v) => { st.style = v; draw(); }, { label: t('Chart type') }));

    const tKey = totalKey(st.metric);
    const items = (dimMap[st.dim] || [])
      .map((it, idx) => ({
        ...it,
        displayName: it.isOther ? t('Other') : (it.name || it.key),
        color: it.isOther ? TONES.neutral : colorAt(idx),
        metricTotal: Number(it[tKey] || 0),
      }))
      .sort((a, b) => (a.isOther ? 1 : 0) - (b.isOther ? 1 : 0) || (b.metricTotal - a.metricTotal));
    const toggle = (key) => {
      if (st.selected.has(key)) st.selected.delete(key); else st.selected.add(key);
      draw();
    };

    if (items.length) {
      const all = h('button', {
        type: 'button', class: ['gv-pick', st.selected.size === 0 ? 'is-on' : ''], 'aria-pressed': st.selected.size === 0 ? 'true' : 'false',
        onclick: () => { st.selected.clear(); draw(); },
      }, t('All ({n})', { n: fmt.int(items.length) }));
      const chips = items.slice(0, 12).map((it) => {
        const on = st.selected.has(it.key);
        const dim = st.selected.size > 0 && !on;
        const sw = h('span', { class: 'gv-sw' });
        sw.style.setProperty('background', it.color);
        return h('button', {
          type: 'button', class: ['gv-pick', on ? 'is-iso' : '', dim ? 'is-dim' : ''], 'aria-pressed': on ? 'true' : 'false',
          title: `${it.displayName} \u00b7 ${fmtMetric(it.metricTotal, st.metric)}`,
          onclick: () => toggle(it.key),
        }, sw, h('span', { class: 'gv-pick-name' }, it.displayName), h('span', { class: 'gv-pick-v tabular' }, fmtMetric(it.metricTotal, st.metric, true)));
      });
      mount(picker, h('div', { class: 'gv-pick-row' }, all, ...chips));
    } else {
      picker.replaceChildren();
    }

    const active = st.selected.size ? items.filter((it) => st.selected.has(it.key)) : items;
    const totalVisible = active.reduce((acc, it) => acc + it.metricTotal, 0);
    const totalAll = items.reduce((acc, it) => acc + it.metricTotal, 0);

    let refLine = null;
    if (st.metric === 'cost' && active.length === 1) {
      const only = active[0];
      if (st.dim === 'project') {
        const pm = projById.get(String(only.key || '').toLowerCase());
        const capAmt = isNum(only.capAmount) ? only.capAmount : (pm && isNum(pm.amount) ? pm.amount : null);
        if (isNum(capAmt) && capAmt > 0) refLine = { value: capAmt, label: t('Monthly cap {v}', { v: fmt.currency(capAmt, ccy) }), color: TONES.danger };
      } else if (st.dim === 'user') {
        const u = userByEmail.get(String(only.key || '').toLowerCase());
        const cap = u ? effectiveUserCostCap(u, policy) : 0;
        if (cap > 0) refLine = { value: cap, label: t('Personal cap {v}', { v: fmt.currency(cap, ccy) }), color: TONES.danger };
      }
    }

    const titles = {
      project: { cost: t('AI spend trend by project'), tokens: t('Token usage trend by project'), requests: t('Request trend by project') },
      user: { cost: t('AI spend trend by user'), tokens: t('Token usage trend by user'), requests: t('Request trend by user') },
      model: { cost: t('AI spend trend by model'), tokens: t('Token usage trend by model'), requests: t('Request trend by model') },
    };
    const sumEl = h('span', { class: 'gv-ex-sum tabular' });
    countUpText(sumEl, fmtMetric(totalVisible, st.metric), { duration: 650 });
    const canvas = h('div', { class: 'gv-ex-canvas' });
    mount(chartPane,
      h('div', { class: 'gv-ex-pane-head' },
        h('div', { class: 'gv-ex-pane-title' },
          h('span', null, titles[st.dim][st.metric]),
          st.selected.size ? badge(t('{n} selected', { n: fmt.int(st.selected.size) }), 'info', { size: 'sm' }) : null,
          refLine ? badge(refLine.label, 'danger', { size: 'sm' }) : null),
        h('div', { class: 'gv-ex-pane-right' },
          st.selected.size ? button({ label: t('Reset selection'), size: 'xs', variant: 'ghost', onClick: () => { st.selected.clear(); draw(); } }) : null,
          sumEl)),
      canvas);

    if (!trends || !active.length) {
      mount(canvas, emptyState({
        icon: 'bar-chart', compact: true,
        title: pc && pc.adminOnly ? t('Detailed breakdown is admin-only') : t('No usage trend in selected period'),
        body: pc && pc.adminOnly
          ? t('Sign in as an administrator to explore per-project, per-user and per-model governance trends.')
          : t('Select a wider date range above or wait for inference usage logs to arrive.'),
      }));
    } else {
      const opts = {
        buckets: trends.buckets,
        granularity: trends.granularity || 'day',
        series: active.map((it) => ({ key: it.key, name: it.displayName, values: it[st.metric] || [], color: it.color })),
        height: 280,
        legend: false,
        integer: st.metric === 'requests',
        yFormat: (v) => fmtMetric(v, st.metric, true),
        valueFormat: (v) => fmtMetric(v, st.metric, false),
        referenceLine: refLine,
      };
      requestAnimationFrame(() => {
        if (!canvas.isConnected) return;
        if (st.style === 'stackedBar') barChart(canvas, { ...opts, stacked: true });
        else if (st.style === 'stackedArea') lineChart(canvas, { ...opts, stacked: true, area: true });
        else lineChart(canvas, { ...opts, stacked: false, area: opts.series.length <= 2 });
      });
    }

    const rankTitle = { project: t('Project breakdown & caps'), user: t('User breakdown & caps'), model: t('Model breakdown') }[st.dim];
    const list = h('div', { class: 'gv-rank-list' });
    if (!items.length) {
      list.append(emptyState({ icon: 'layers', compact: true, title: t('No breakdown data') }));
    } else {
      items.slice(0, 8).forEach((it, i) => {
        const on = st.selected.has(it.key);
        const dim = st.selected.size > 0 && !on;
        const share = totalAll > 0 ? (it.metricTotal / totalAll) * 100 : 0;
        let ratio = totalAll > 0 ? it.metricTotal / totalAll : 0;
        let color = it.color;
        let meta = h('span', { class: 'gv-rank-sub tabular' }, shareText(share));
        let open = null;
        if (st.dim === 'project' && !it.isOther) {
          const pm = projById.get(String(it.key || '').toLowerCase());
          const capAmt = isNum(it.capAmount) ? it.capAmount : (pm && isNum(pm.amount) ? pm.amount : null);
          const paused = Boolean(!(pm && pm.lifted) && (it.paused || (pm && pm.paused)));
          // Lifted for this period (or still being lifted) and notify-only caps are named next to the figures.
          const capNote = pm && pm.releasing ? t('Lift being applied')
            : (pm && pm.lifted ? t('Lifted this period') : (pm && pm.action === 'notify' ? t('Notify only') : ''));
          if (isNum(capAmt) && capAmt > 0 && st.metric === 'cost') {
            const spentP = pm && isNum(pm.spent) ? pm.spent : it.totalCost;
            const up = (spentP / capAmt) * 100;
            ratio = Math.min(1, up / 100);
            color = paused || up >= 100 ? TONES.danger : (up >= 80 ? TONES.warning : it.color);
            meta = h('span', { class: ['gv-rank-sub tabular', paused || up >= 100 ? 'is-danger' : (up >= 80 ? 'is-warn' : '')] },
              paused ? `${t('Paused')} \u00b7 ${fmt.currency(capAmt, ccy)}` : `${pctText(up)} / ${fmt.currency(capAmt, ccy)}${capNote ? ` \u00b7 ${capNote}` : ''}`);
          } else {
            meta = h('span', { class: 'gv-rank-sub tabular' }, `${t('No limit')} \u00b7 ${shareText(share)}`);
          }
        } else if (st.dim === 'user' && !it.isOther) {
          const u = userByEmail.get(String(it.key || '').toLowerCase());
          const pos = u ? userPosture(u, policy) : null;
          const up = u ? userCapPct(u, policy) : null;
          if (pos === 'blocked') {
            color = TONES.danger;
            meta = h('span', { class: 'gv-rank-sub is-danger' }, t('Blocked'));
          } else if (u && effectiveUserCostCap(u, policy) > 0 && isNum(up)) {
            meta = h('span', { class: ['gv-rank-sub tabular', up >= 80 ? 'is-warn' : ''] }, `${t('Cap')} ${pctText(up)} \u00b7 ${shareText(share)}`);
          }
          if (u && u.uid) {
            open = h('button', {
              type: 'button', class: 'gv-rank-open', title: t('Inspect user details'), 'aria-label': t('Inspect {email}', { email: it.displayName }),
              onclick: (ev) => { ev.stopPropagation(); openUserDrawer(u.uid, { email: u.email, scope: 'antigravity', onChanged: () => ctx.rerender() }); },
            }, icon('external', { size: 12 }));
          }
        }
        const sw = h('span', { class: 'gv-sw' });
        sw.style.setProperty('background', it.color);
        const fill = h('span', { class: 'gv-rank-fill' });
        fill.style.setProperty('--w', `${Math.max(it.metricTotal > 0 ? 2 : 0, Math.min(100, ratio * 100))}%`);
        fill.style.setProperty('background', color);
        const row = h('div', {
          class: ['gv-rank-row', on ? 'is-iso' : '', dim ? 'is-dim' : ''], role: 'button', tabindex: '0',
          onclick: () => toggle(it.key),
          onkeydown: (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); toggle(it.key); } },
        },
          h('div', { class: 'gv-rank-top' },
            h('span', { class: 'gv-rank-idx tabular' }, String(i + 1)),
            sw,
            h('span', { class: 'gv-rank-name', title: it.displayName }, it.displayName),
            h('span', { class: 'gv-rank-v tabular' }, fmtMetric(it.metricTotal, st.metric)),
            open),
          h('div', { class: 'gv-rank-bar' }, h('span', { class: 'gv-rank-track' }, fill), meta));
        row.style.setProperty('--ri', String(i));
        list.append(row);
      });
    }
    mount(rankPane,
      h('div', { class: 'gv-ex-pane-head' },
        h('span', { class: 'gv-ex-pane-title' }, rankTitle),
        h('span', { class: 'gv-panel-hint tabular' }, t('{n} items', { n: fmt.int(items.length) }))),
      list);
  };

  draw();
  return root;
}
