/**
 * WTU Pools & Quota: Gemini Enterprise weekly WTU pools (usage, refill clock, refill schedule, burn-rate forecast),
 * whether caps follow the pool clock (period = wtu_cycle), and one person's self-service quota status.
 * Data: Caps API v1.6 (GET /v1/wtu/pools, GET /v1/users/{email}/quota-status).
 */
import { h, mount } from '../core/dom.js';
import { t } from '../core/i18n.js';
import { fmt, isNum, DASH, getTimezone } from '../core/format.js';
import { api, isAbort } from '../core/api.js';
import { isAdmin } from '../core/state.js';
import {
  pageHeader, kpi, card, dataTable, badge, banner, kv, progress, button, setBusy, textInput, emptyState, errorState, skeleton,
} from '../core/components.js';
import { pageFlow } from './_shared.js';

const LEVEL_TONES = { ok: 'success', warning: 'warning', critical: 'danger', exhausted: 'danger', unknown: 'neutral' };
const LEVEL_LABELS = { ok: 'OK', warning: 'Warning', critical: 'Critical', exhausted: 'Exhausted', unknown: 'Unknown' };
const FACTOR_LABELS = {
  personal_cap: 'Personal cap', personal_wtu: 'Personal WTU slot', wtu_pool: 'Shared WTU pool', manual_block: 'Blocked by an administrator',
};
const CLOCK_LABELS = {
  live: 'Live', refilled: 'Refilled (idle)', last_known: 'Last known', extrapolated: 'Extrapolated', none: 'No window yet',
};

const KPI_TONE = { danger: 'rose', warning: 'amber', neutral: null, success: null };

const EXTRAPOLATED_TIP = 'The last quota window ended and Google has not reported a new one yet. The reset time continues the 7-day cycle of that window and is corrected as soon as a new window starts.';

/** "Dec 24, 09:00 (Asia/Seoul)": the moment in the display time zone, which is named. */
export function zonedTime(iso) {
  return iso ? `${fmt.dateTime(iso)} (${getTimezone() || 'UTC'})` : DASH;
}

function utilTone(pct) {
  if (!isNum(pct)) return 'neutral';
  if (pct >= 90) return 'danger';
  if (pct >= 75) return 'warning';
  return 'success';
}

export function untilText(iso, refIso = null) {
  if (!iso) return DASH;
  const targetMs = new Date(iso).getTime();
  if (!Number.isFinite(targetMs)) return DASH;
  let refMs = Date.now();
  if (refIso !== null && refIso !== undefined && refIso !== '') {
    const parsedRef = typeof refIso === 'number' ? refIso : new Date(refIso).getTime();
    if (Number.isFinite(parsedRef)) refMs = parsedRef;
  }
  const ms = targetMs - refMs;
  if (!Number.isFinite(ms)) return DASH;
  if (ms <= 0) return t('now');
  const hrs = Math.floor(ms / 3600000);
  const days = Math.floor(hrs / 24);
  return days > 0 ? t('in {d}d {h}h', { d: days, h: hrs % 24 }) : t('in {h}h {m}m', { h: hrs, m: Math.floor((ms % 3600000) / 60000) });
}

/* The point-in-time input is a wall-clock time in the workspace time zone, the zone the banner and every time on the
 * page are shown in (it used to be read in the browser's zone: 9 hours off for a UTC browser and a Seoul workspace;
 * QA WS4-12). Offsets come from Intl, so daylight saving time is handled. */
function zoneOffsetMs(ms, zone) {
  try {
    const parts = {};
    new Intl.DateTimeFormat('en-US', {
      timeZone: zone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
    }).formatToParts(new Date(ms)).forEach((p) => { parts[p.type] = p.value; });
    const asUtc = Date.UTC(+parts.year, +parts.month - 1, +parts.day, +parts.hour % 24, +parts.minute, +parts.second);
    return Number.isFinite(asUtc) ? asUtc - Math.floor(ms / 1000) * 1000 : 0;
  } catch (e) {
    return 0;
  }
}

export function wallTimeToIso(local, zone) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(String(local || '').trim());
  if (!m) return '';
  const guess = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
  const tz = zone || 'UTC';
  let ms = guess - zoneOffsetMs(guess, tz);
  ms = guess - zoneOffsetMs(ms, tz);
  const d = new Date(ms);
  return Number.isFinite(d.getTime()) ? d.toISOString().replace(/\.\d{3}Z$/, 'Z') : '';
}

export function isoToWallTime(iso, zone) {
  const ms = new Date(iso).getTime();
  if (!Number.isFinite(ms)) return '';
  return new Date(ms + zoneOffsetMs(ms, zone || 'UTC')).toISOString().slice(0, 16);
}

/** A deep-link as_of: RFC 3339 instants pass through; a bare wall time (2026-12-10T00:00, a bookmark) is read in the
 *  workspace zone instead of being sent as is (the API answers 400 to it; QA WS4-13). */
export function normalizeAsOf(raw, zone) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/i.test(s)) return s;
  return wallTimeToIso(s, zone) || s;
}

export default async function render(ctx) {
  const zone = getTimezone() || 'UTC';
  const rawAsOf = (ctx.query && ctx.query.get && ctx.query.get('as_of')) || '';
  const asOf = normalizeAsOf(rawAsOf, zone);
  const asOfInput = textInput({ type: 'datetime-local', value: asOf ? isoToWallTime(asOf, zone) : '', attrs: { 'aria-label': t('Point in time ({tz})', { tz: zone }), title: t('Point in time ({tz})', { tz: zone }) } });
  const go = (iso) => {
    const q = iso ? `?as_of=${encodeURIComponent(iso)}` : '';
    window.location.hash = `#/wtu${q}`;
  };
  const header = pageHeader({
    title: t('WTU Pools & Quota'),
    desc: t('Gemini Enterprise weekly WTU pools from Cloud Monitoring: how full each pool is, when quota refills, and whether it runs out before then.'),
    actions: h('div', { class: 'row wrap' },
      asOfInput,
      h('span', { class: 'cell-sub', 'data-testid': 'wtu-asof-tz' }, zone),
      button({ label: t('View at this time'), icon: 'clock', onClick: () => { const iso = wallTimeToIso(asOfInput.value, zone); if (iso) go(iso); } }),
      button({ label: t('Now'), icon: 'refresh', variant: asOf ? 'primary' : 'secondary', onClick: () => go('') })),
  });
  return pageFlow(ctx, {
    header,
    kpiCount: 4,
    fetcher: () => {
      const params = {};
      if (asOf) params.as_of = asOf;
      if (ctx.refresh) {
        params.refresh = '1';
        params.fresh = '1';
      }
      return api.get('/api/v1/governance/antigravity/wtu', params, { signal: ctx.signal });
    },
    render: (body, d) => renderPage(ctx, body, d || {}, asOf),
  });
}

function renderPage(ctx, body, d, asOf) {
  const projects = (d.projects || []).filter((p) => (p.pools || []).length);
  const pools = projects.flatMap((p) => (p.pools || []).map((pl) => ({ ...pl, project: p.project_id, source: p.source })));
  const s = d.summary || {};
  const active = pools.filter((p) => p.active);
  const nextRefill = pools.map((p) => p.next_reset).filter(Boolean).sort()[0] || null;
  const maxUtil = pools.reduce((m, p) => (isNum(p.utilization_pct) && p.utilization_pct > m ? p.utilization_pct : m), 0);

  const refTime = asOf || d.asOf || null;

  if (asOf) {
    body.append(banner({ tone: 'info', iconName: 'clock', title: t('Point-in-time view: {time}', { time: fmt.dateTime(asOf) }), text: t('Pool usage and refill clocks as they were at that moment. Press Now to return to live data.') }));
  }

  body.append(h('div', { class: 'kpi-grid' },
    kpi({ label: t('Highest pool usage'), value: pools.length ? `${fmt.num(maxUtil, 2)}%` : DASH, tip: t('Highest utilization among all pools (usage of the active windows / weekly limit).'), icon: 'gauge', tone: KPI_TONE[utilTone(maxUtil)] || null }),
    kpi({ label: t('Active pools'), value: fmt.int(active.length), meta: t('{n} pools in {p} projects', { n: pools.length, p: projects.length }), icon: 'layers' }),
    kpi({ label: t('Next refill'), value: nextRefill ? untilText(nextRefill, refTime) : DASH, meta: nextRefill ? zonedTime(nextRefill) : t('No active window'), icon: 'clock' }),
    kpi({ label: t('Pools at risk'), value: fmt.int(s.at_risk_pools || 0), tip: t('Pools that will run out before their next refill at the current burn rate.'), icon: 'alert-triangle', tone: (s.at_risk_pools || 0) > 0 ? 'rose' : null })));

  body.append(policyCard(d.policy, refTime));

  if (!pools.length) {
    body.append(card({ body: emptyState({ icon: 'gauge', title: t('No WTU pool found'), body: t('No managed project publishes Gemini Enterprise WTU quota metrics yet. They appear after developers use Antigravity with a Gemini Enterprise license.') }) }));
  } else {
    const grid = h('div', { class: 'grid' });
    pools.forEach((p) => { const c = poolCard(p, refTime); c.classList.add('span-6'); grid.append(c); });
    body.append(grid);
    body.append(refillCard(pools, refTime));
  }

  if ((s.unreadable_projects || []).length) {
    body.append(banner({ tone: 'warning', title: t('{n} projects could not be read', { n: s.unreadable_projects.length }), text: s.unreadable_projects.join(', ') }));
  }

  body.append(quotaLookupCard(ctx, asOf, refTime));
  return null;
}

const PERIOD_LABELS = {
  daily: 'Daily',
  weekly: 'Weekly',
  monthly: 'Monthly',
  custom: 'Custom',
  wtu_cycle: 'Follows the WTU pool (wtu_cycle)',
};

function periodBadgeText(period) {
  if (!period) return DASH;
  const key = String(period).trim().toLowerCase();
  return t(PERIOD_LABELS[key] || period);
}

function policyCard(pol, refTime = null) {
  if (!pol) return h('div');
  const aligned = pol.period === 'wtu_cycle';
  const rows = kv([
    [t('Cap period'), aligned ? badge(t('Follows the WTU pool (wtu_cycle)'), 'success', { dot: true }) : badge(periodBadgeText(pol.period), 'neutral')],
    [t('Current window'), pol.windowStart ? `${fmt.dateTime(pol.windowStart)} \u2192 ${fmt.dateTime(pol.nextReset)}` : DASH],
    [t('Next cap reset'), pol.nextReset ? `${zonedTime(pol.nextReset)} \u00b7 ${untilText(pol.nextReset, refTime)}` : DASH],
    aligned ? [t('Anchor pool'), `${pol.anchorProject || DASH} \u00b7 ${pol.anchorEdition || DASH} \u00b7 ${t(CLOCK_LABELS[String(pol.windowSource || '').replace('wtu_', '')] || pol.windowSource || '')}`] : null,
    [t('Default cap'), isNum(pol.costCap) && pol.costCap > 0 ? fmt.currency(pol.costCap, pol.currency || 'USD') : t('None')],
  ]);
  return card({
    title: t('Cap reset alignment'),
    subtitle: aligned
      ? t('Every person\u2019s cap resets together with the Gemini Enterprise pool, so refill times no longer differ per person.')
      : t('Caps reset on their own calendar. Set the cap period to wtu_cycle to reset caps together with the WTU pool.'),
    body: rows,
  });
}

const LICENSE_TIER_LABELS = {
  ENTERPRISE_STANDARD: 'Enterprise Standard',
  ENTERPRISE_PLUS: 'Enterprise Plus',
};

export function poolCard(p, refTime = null) {
  const guessed = p.clock_source === 'extrapolated';
  const pct = p.utilization_pct;
  const tone = utilTone(pct);
  const tierLabel = LICENSE_TIER_LABELS[p.license_tier] || (p.license_tier ? String(p.license_tier) : t('Unknown'));
  const title = h('div', { class: 'row wrap' },
    h('span', { class: 'cell-mono' }, p.project),
    badge(tierLabel, 'neutral', { size: 'sm' }),
    badge(p.location, 'neutral', { size: 'sm' }),
    badge(t(CLOCK_LABELS[p.clock_source] || p.clock_source || DASH), guessed ? 'warning' : (p.active ? 'success' : 'neutral'), { size: 'sm', dot: true, title: guessed ? t(EXTRAPOLATED_TIP) : null }),
    p.at_risk ? badge(t('Runs out before refill'), 'danger', { size: 'sm', dot: true }) : null);
  const bar = h('div', { class: 'stack-sm' },
    h('div', { class: 'row between' },
      h('span', { class: 'kpi-value' }, isNum(pct) ? `${fmt.num(pct, 2)}%` : DASH),
      h('span', { class: 'muted' }, `${fmt.compact(p.usage_wtu)} / ${fmt.compact(p.limit_wtu)} WTU`)),
    progress(isNum(pct) ? pct / 100 : 0, tone === 'success' ? 'success' : tone));
  const details = kv([
    [t('Shared reset for everyone'), p.next_reset ? h('div', { class: 'cell-stack' }, h('span', { class: 'fw-600', 'data-testid': 'wtu-reset' }, zonedTime(p.next_reset)), h('span', { class: 'cell-sub' }, guessed ? `${untilText(p.next_reset, refTime)} \u00b7 ${t('estimated from the 7-day cycle')}` : untilText(p.next_reset, refTime))) : (p.last_window_ended_at ? t('Fully refilled since {time}', { time: fmt.dateTime(p.last_window_ended_at) }) : DASH)],
    [t('Fully refilled at'), p.full_refill_at ? fmt.dateTime(p.full_refill_at) : DASH],
    [t('Burn rate'), isNum(p.burn_rate_wtu_per_hour) ? t('{n} WTU / hour', { n: fmt.compact(p.burn_rate_wtu_per_hour) }) : DASH],
    [t('Runs out at'), p.projected_exhaustion_at ? fmt.dateTime(p.projected_exhaustion_at) : t('Not within 2 weeks')],
    [t('Usage at next refill'), isNum(p.projected_usage_pct_at_reset) ? `${fmt.num(p.projected_usage_pct_at_reset, 1)}%` : DASH],
    [t('Rejected requests'), fmt.int(p.exceeded_requests)],
  ]);
  return card({ title, body: h('div', { class: 'stack' }, bar, details), source: `discoveryengine.googleapis.com/quota/ratev2/${p.tier_metric || ''}` });
}

function refillCard(pools, refTime = null) {
  // Tiny entries (a few dozen WTU) come from the short helper call Antigravity makes when a session starts; they are left
  // out so the schedule shows the amounts that matter.
  const rows = pools.flatMap((p) => (p.refill_schedule || []).filter((r) => r.wtu >= 1000).map((r) => ({ ...r, project: p.project, location: p.location, edition: p.edition })));
  return card({
    title: t('Refill schedule'),
    subtitle: t('Quota used at a given time comes back 7 days later. Small entries from session start-up calls (under 1,000 WTU) are not listed.'),
    body: dataTable({
      columns: [
        { key: 'at', label: t('Refill at'), render: (r) => fmt.dateTime(r.at), value: (r) => r.at },
        { key: 'in', label: t('In'), render: (r) => untilText(r.at, refTime), value: (r) => r.at, csv: (r) => untilText(r.at, refTime) },
        { key: 'wtu', label: t('WTU returned'), align: 'num', format: fmt.int },
        { key: 'project', label: t('Project'), render: (r) => h('span', { class: 'cell-mono' }, r.project) },
        { key: 'location', label: t('Location') },
        { key: 'window_start', label: t('Window started'), render: (r) => fmt.dateTime(r.window_start), value: (r) => r.window_start },
      ],
      rows, pageSize: 8, searchable: false, initialSort: { key: 'at', dir: 'asc' }, exportName: 'wtu-refill-schedule',
      emptyText: t('No active window: every pool is fully refilled.'),
    }),
  });
}

function quotaLookupCard(ctx, asOf = null, refTime = null) {
  const host = h('div', { class: 'stack' });
  if (!isAdmin()) {
    mount(host, emptyState({ icon: 'lock', compact: true, title: t('Administrators only'), body: t('Looking up a person\u2019s quota status needs the administrator role.') }));
    return card({ title: t('Personal quota status'), body: host });
  }
  const input = textInput({ type: 'email', placeholder: 'name@example.com', attrs: { 'aria-label': t('Email') } });
  const result = h('div', { 'aria-live': 'polite' });
  let lookupSeq = 0;
  let lookupAc = null;
  if (ctx.signal) ctx.signal.addEventListener('abort', () => { if (lookupAc) lookupAc.abort(); }, { once: true });
  const lookupBtn = button({ label: t('Look up'), icon: 'search', variant: 'primary' });
  const run = async () => {
    const email = String(input.value || '').trim();
    if (!email) return;
    const seq = ++lookupSeq;
    if (lookupAc) lookupAc.abort();
    const ac = new AbortController();
    lookupAc = ac;
    setBusy(lookupBtn, true, t('Loading'));
    mount(result, skeleton('block'));
    try {
      const params = { email };
      if (asOf) params.as_of = asOf;
      const res = await api.get('/api/v1/governance/antigravity/quota-status', params, { signal: ac.signal });
      if (seq !== lookupSeq || ac.signal.aborted || ctx.signal.aborted) return;
      mount(result, quotaView(res.data || {}, refTime));
    } catch (err) {
      if (isAbort(err) || seq !== lookupSeq || ac.signal.aborted || ctx.signal.aborted) return;
      mount(result, errorState(err, { compact: true, onRetry: run }));
    } finally {
      if (seq === lookupSeq && lookupBtn.isConnected) setBusy(lookupBtn, false);
    }
  };
  lookupBtn.addEventListener('click', run);
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  mount(host, h('div', { class: 'row wrap' }, input, lookupBtn), result);
  return card({
    title: t('Personal quota status'),
    subtitle: t('What a developer sees before a request fails: how much is used, when it resets, which limit stops them first, and whom to contact.'),
    body: host,
  });
}

function quotaView(q, refTime = null) {
  const hd = q.headline || {};
  const pc = q.personal_cap || {};
  const lvl = q.level || 'unknown';
  const parts = [
    h('div', { class: 'row wrap' },
      badge(t(LEVEL_LABELS[lvl] || lvl), LEVEL_TONES[lvl] || 'neutral', { dot: true }),
      h('span', { class: 'kpi-value' }, isNum(hd.percent_used) ? `${fmt.num(hd.percent_used, 1)}%` : DASH),
      h('span', { class: 'muted' }, hd.limiting_factor ? t(FACTOR_LABELS[hd.limiting_factor] || hd.limiting_factor) : '')),
    progress(isNum(hd.percent_used) ? hd.percent_used / 100 : 0, LEVEL_TONES[lvl] === 'danger' ? 'danger' : (LEVEL_TONES[lvl] === 'warning' ? 'warning' : 'success')),
    kv([
      [t('Status'), q.status || DASH],
      [t('Resets at'), hd.resets_at ? `${fmt.dateTime(hd.resets_at)} (${untilText(hd.resets_at, refTime)})` : DASH],
      [t('Runs out at'), hd.projected_exhaustion_at ? fmt.dateTime(hd.projected_exhaustion_at) : t('Not before the reset')],
      [t('Cap period'), periodBadgeText(pc.period_type)],
      [t('Personal cap'), (pc.limit && isNum(pc.limit.cost_cap)) ? (pc.limit.cost_cap === 0 ? t('No limit') : fmt.currency(pc.limit.cost_cap, pc.limit.currency || 'USD')) : t('None')],
      [t('Spent this period'), pc.usage ? fmt.currency(pc.usage.estimated_cost, pc.usage.currency || 'USD') : DASH],
      [t('Policy source'), pc.rule_source || DASH],
      [t('Personal WTU slot'), (q.wtu && q.wtu.personal_available) ? t('Published') : t('Not published by Google for this project')],
      [t('Contact'), q.contact || DASH],
    ]),
  ];
  (q.messages || []).forEach((m) => parts.push(banner({ tone: lvl === 'ok' ? 'info' : 'warning', text: m })));
  if (q.block) {
    parts.push(banner({ tone: 'danger', title: t('Access is paused'), text: t('Reason: {reason}. Restored at {time}.', { reason: q.block.reason || q.block.limit_hit || DASH, time: q.block.restore_at ? fmt.dateTime(q.block.restore_at) : t('the next reset') }) }));
  }
  if ((q.tips || []).length) {
    parts.push(card({ title: t('Tips'), body: h('ul', { class: 'stack-sm' }, q.tips.map((tip) => h('li', null, tip))) }));
  }
  return h('div', { class: 'stack' }, parts);
}
