/**
 * Quota Forecast: probability of exhausting the pool before reset, a calibration scorecard against the linear 24h
 * baseline, per-user percentile caps and tokens per merged pull request.
 */
import { h } from '../core/dom.js';
import { t } from '../core/i18n.js';
import { fmt, isNum, DASH } from '../core/format.js';
import { pageHeader, kpi, card, dataTable, badge, banner, emptyState, userCell } from '../core/components.js';
import { barChart, TONES } from '../core/charts.js';
import { pageFlow, fetchRange, chartCard, mountCharts } from './_shared.js';

const STABILITY = {
  stable: ['Stable', 'success'],
  rising: ['Rising', 'warning'],
  falling: ['Falling', 'info'],
};

const METHOD_LABELS = {
  baseline: 'Linear 24h baseline',
  'montecarlo 7d': 'Monte Carlo (7 days)',
  'montecarlo all history': 'Monte Carlo (all history)',
  'sre multiwindow': 'SRE multiwindow burn rate',
};

const LIMIT_LABELS = { median: 'Median', p70: '70th percentile', p85: '85th percentile' };

const SCORE_LIMIT = 'p85';
const MIN_POINTS = 20;
const POOL_LABELS = { weekly: 'weekly pool', rolling5h: '5-hour rolling pool' };
const MODE_LABELS = { prior: 'limit from prior pools', fixed: 'fixed limit' };
const fewPoints = (r) => !(r.points >= MIN_POINTS);
const dimmed = (r, node) => (fewPoints(r) ? h('span', { class: 'muted' }, node) : node);
const BINS = [[0, 0.2], [0.2, 0.4], [0.4, 0.6], [0.6, 0.8], [0.8, 1]];

const methodLabel = (m) => (METHOD_LABELS[m] ? t(METHOD_LABELS[m]) : String(m));
const orDash = (v, f) => (isNum(v) ? f(v) : DASH);
const dateTimeOrDash = (iso) => (iso ? fmt.dateTime(iso) : DASH);

function stabilityBadge(stability) {
  const def = stability && STABILITY[stability.label];
  if (!def) return badge(t('Unknown'), 'neutral');
  return badge(t(def[0]), def[1], { dot: true });
}

/** The exhaustion card: a time is only ever shown next to the probability it belongs to. */
function exhaustionCard(d) {
  const mc = d.montecarlo;
  const bl = d.baseline;
  const body = h('div', { class: 'stack' });
  if (!mc || !isNum(mc.exhaustProbBeforeReset)) {
    body.append(h('div', { class: 'row' }, h('span', { class: 'muted' }, t('Usage trend')), stabilityBadge(d.stability)));
    body.append(emptyState({ icon: 'gauge', title: t('No forecast available'), body: t('There is no open pool or usage source to forecast from.'), compact: true }));
    return card({ title: t('Exhaustion before reset'), body });
  }
  const at = mc.exhaustAt || {};
  const times = [['p50', at.p50], ['p85', at.p85], ['p95', at.p95]];
  body.append(h('div', { class: 'kpi-grid' },
    kpi({
      label: t('Probability of exhausting before reset'), value: fmt.pct(mc.exhaustProbBeforeReset, 0), icon: 'gauge',
      meta: t('{n} simulated runs', { n: fmt.int(mc.n) }),
      tip: t('Share of simulated futures in which the pool runs out before it resets. Each future hour is drawn from the same hour of day in the last 7 days.'),
    }),
    kpi({ label: t('Used so far'), value: fmt.compact(d.used), meta: t('Limit {limit}', { limit: fmt.compact(d.limit) }), icon: 'activity' }),
    kpi({ label: t('Next reset'), value: dateTimeOrDash(d.reset), icon: 'clock' })));
  body.append(h('div', { class: 'row' },
    h('span', { class: 'muted' }, t('Usage trend')), stabilityBadge(d.stability),
    d.stability && isNum(d.stability.ratio) ? h('span', { class: 'muted' }, t('Last 7 days vs the 7 days before: {ratio}', { ratio: fmt.pct(d.stability.ratio, 0) })) : null));
  if (d.stability && d.stability.label === 'rising') {
    body.append(banner({ tone: 'warning', title: t('Usage is rising'), text: t('Recent usage is well above the week before, so this forecast is less reliable.') }));
  }
  body.append(dataTable({
    columns: [
      { key: 'q', label: t('Share of runs'), render: (r) => r.q },
      { key: 'time', label: t('Exhausted by'), render: (r) => dateTimeOrDash(r.time) },
      { key: 'prob', label: t('Probability'), align: 'num', render: () => fmt.pct(mc.exhaustProbBeforeReset, 0) },
    ],
    rows: times.map(([q, time]) => ({ q, time })), searchable: false, pageSize: 5,
  }));
  if (bl) {
    body.append(h('div', { class: 'row' },
      h('span', { class: 'muted' }, t('Linear 24h baseline')),
      badge(bl.atRisk ? t('At risk') : t('Not at risk'), bl.atRisk ? 'danger' : 'success', { dot: true }),
      h('span', { class: 'muted' }, t('Projected use at reset: {pct}', { pct: orDash(bl.projectedUsagePctAtReset, (v) => `${fmt.num(v, 0)}%`) }))));
  }
  return card({
    title: t('Exhaustion before reset'),
    subtitle: d.limitBasis ? t('Limit: {basis}', { basis: d.limitBasis }) : null,
    body,
  });
}

function scorecardTable(sc) {
  const rows = sc.rows;
  const basis = `${t(POOL_LABELS[sc.pool] || sc.pool)} \u00b7 ${t(MODE_LABELS[sc.mode] || sc.mode)}`;
  const num = (f) => (v, r) => dimmed(r, f(v));
  return card({
    title: t('Scorecard'),
    subtitle: t('Every 6 hours the forecast is scored against what happened. Lower Brier score is better.'),
    flush: true,
    body: h('div', null,
      h('div', { class: 'muted', style: 'padding: 0 16px 8px' }, basis),
      dataTable({
        columns: [
          { key: 'limit', label: t('Limit'), render: (r) => dimmed(r, t(LIMIT_LABELS[r.limit] || r.limit)), value: (r) => r.limit },
          {
            key: 'method', label: t('Method'), value: (r) => r.method,
            render: (r) => h('span', { class: fewPoints(r) ? 'muted' : null }, methodLabel(r.method),
              fewPoints(r) ? badge(t('too few points (n<20)'), 'neutral', { size: 'sm' }) : null),
          },
          { key: 'brier', label: t('Brier score'), align: 'num', render: (r) => dimmed(r, orDash(r.brier, (x) => fmt.num(x, 3))), value: (r) => r.brier },
          { key: 'accuracy', label: t('Accuracy'), align: 'num', render: (r) => dimmed(r, fmt.pct(r.accuracy, 0)), value: (r) => r.accuracy },
          { key: 'misses', label: t('Misses'), align: 'num', render: (r) => dimmed(r, fmt.int(r.misses)), value: (r) => r.misses },
          { key: 'falseAlarms', label: t('False alarms'), align: 'num', render: (r) => dimmed(r, fmt.int(r.falseAlarms)), value: (r) => r.falseAlarms },
          { key: 'points', label: t('Points'), align: 'num', format: fmt.int },
          { key: 'weeks', label: t('Weeks'), align: 'num', format: fmt.int },
        ],
        rows, pageSize: 12, searchable: false, exportName: 'forecast-scorecard',
      })),
  });
}

const rangePct = (ci) => `${fmt.num(ci[0] * 100, 0)}\u2013${fmt.num(ci[1] * 100, 0)}%`;

/** The chart library has no error bars, so each bucket's 90% interval is shown as text next to the chart. */
function intervalsCard(rows) {
  const scored = rows.filter((r) => r.limit === SCORE_LIMIT);
  const cell = (r, lo) => {
    const b = (r.buckets || []).find((x) => x.lo === lo);
    return b && b.n > 0 && Array.isArray(b.ci90) ? `${rangePct(b.ci90)} (n=${fmt.int(b.n)})` : DASH;
  };
  const table = dataTable({
    columns: [
      { key: 'bin', label: t('Predicted probability'), render: (r) => r.bin },
      ...scored.map((m) => ({ key: m.method, label: methodLabel(m.method), align: 'num', render: (r) => r[m.method] })),
    ],
    rows: BINS.map(([lo, hi]) => ({ bin: `${Math.round(lo * 100)}\u2013${Math.round(hi * 100)}%`, ...Object.fromEntries(scored.map((m) => [m.method, cell(m, lo)])) })),
    searchable: false, pageSize: 5,
  });
  return card({
    title: t('Observed rate: 90% interval'),
    subtitle: t('Range the true rate of running out probably lies in, per predicted-probability bin (uniform prior). Few points give a wide range.'),
    flush: true, body: table,
  });
}

function calibrationCard(rows) {
  const tones = [TONES.warning, TONES.teal, TONES.violet, TONES.info];
  const scored = rows.filter((r) => r.limit === SCORE_LIMIT);
  const series = scored.map((r, i) => {
    const byLo = new Map((r.buckets || []).map((b) => [b.lo, b]));
    return {
      key: r.method, name: methodLabel(r.method), color: tones[i % tones.length],
      values: BINS.map(([lo]) => { const b = byLo.get(lo); return b && b.n > 0 ? b.observedRate * 100 : null; }),
    };
  });
  const c = chartCard({
    title: t('Calibration'),
    subtitle: scored.some(fewPoints)
      ? t('Predicted probability against how often the pool really ran out ({limit} limit). Some methods have too few points (n<20).', { limit: t(LIMIT_LABELS[SCORE_LIMIT]) })
      : t('Predicted probability against how often the pool really ran out ({limit} limit)', { limit: t(LIMIT_LABELS[SCORE_LIMIT]) }),
    build: (host) => barChart(host, {
      buckets: BINS.map(([lo, hi]) => t('{range} (ideal {mid})', { range: `${Math.round(lo * 100)}\u2013${Math.round(hi * 100)}%`, mid: `${Math.round(((lo + hi) / 2) * 100)}%` })), series,
      yFormat: (v) => `${fmt.int(v)}%`, valueFormat: (v) => `${fmt.num(v, 0)}%`, height: 240,
    }),
  });
  c.classList.add('span-12');
  return c;
}

function capsCard(c) {
  const hasCap = c && isNum(c.cap);
  const body = h('div', { class: 'stack' });
  body.append(h('div', { class: 'kpi-grid' },
    kpi({
      label: t('Per-user cap'), value: hasCap ? fmt.compact(c.cap) : DASH, icon: 'users',
      meta: c && isNum(c.q) ? t('{pct} percentile of users', { pct: fmt.num(c.q * 100, 0) }) : null,
      tip: t('Cap at the chosen percentile of per-user totals, nearest rank. Heavy outliers stay in the data.'),
    }),
    kpi({ label: t('Users'), value: orDash(c && c.users, fmt.int), icon: 'user' }),
    kpi({ label: t('Users over the cap'), value: orDash(c && c.usersOverCap && c.usersOverCap.length, fmt.int), icon: 'alert-triangle' })));
  if (hasCap && c.usersOverCap && c.usersOverCap.length) {
    body.append(dataTable({
      columns: [{ key: 'user', label: t('User'), render: (r) => userCell(r.user) }],
      rows: c.usersOverCap.map((user) => ({ user })), pageSize: 10, searchable: false, exportName: 'forecast-caps',
    }));
  } else if (!hasCap) {
    body.append(emptyState({ icon: 'users', title: t('No per-user totals'), body: t('Per-user caps need per-user usage totals.'), compact: true }));
  }
  if (c && c.intervention && c.intervention.length) {
    body.append(h('div', { class: 'muted' }, t('Chance of breaching the 85th percentile target, by how far usage has climbed against the percentile line. The general formula is our own derivation from the book figures.')));
    body.append(dataTable({
      columns: [
        { key: 'agePct', label: t('Usage has reached the \u2026 percentile line'), align: 'num', render: (r) => (r.agePct === 0 ? t('Not started (0th)') : t('{n}th percentile', { n: fmt.int(r.agePct) })), value: (r) => r.agePct },
        { key: 'violationProbability', label: t('Chance of breach'), align: 'num', render: (r) => (r.violationProbability >= 1 ? t('100% (breached)') : orDash(r.violationProbability, (x) => fmt.pct(x, 0))), value: (r) => r.violationProbability },
      ],
      rows: c.intervention, searchable: false, pageSize: 6,
    }));
  }
  return card({ title: t('Percentile caps'), body });
}

function outcomesCard(o) {
  const weeks = (o && o.weeks) || [];
  if (!weeks.length) {
    return card({ title: t('Tokens per merged pull request'), body: emptyState({ icon: 'bar-chart', title: t('No outcome data'), body: t('Merged pull request counts are not available.'), compact: true }) });
  }
  const c = chartCard({
    title: t('Tokens per merged pull request'), subtitle: t('Weekly. Weeks with no merged pull request are left blank.'),
    build: (host) => barChart(host, {
      buckets: weeks.map((w) => w.week), granularity: 'week',
      series: [{ key: 'tokensPerMerged', name: t('Tokens per merged pull request'), color: TONES.violet, values: weeks.map((w) => (isNum(w.tokensPerMerged) ? w.tokensPerMerged : null)) }],
      height: 240,
    }),
  });
  c.classList.add('span-12');
  return c;
}

export default async function render(ctx) {
  const header = pageHeader({
    title: t('Quota Forecast'),
    desc: t('Probability of running out of quota before the next reset, scored against a straight-line baseline.'),
  });
  return pageFlow(ctx, {
    header,
    kpiCount: 3,
    fetcher: async () => {
      const [ex, sc, caps, out] = await Promise.all(['exhaustion', 'scorecard', 'caps', 'outcomes'].map((name) => fetchRange(ctx, `/api/v1/forecast/${name}`)));
      const warnings = [ex, sc, caps, out].flatMap((r) => (r && r.meta && r.meta.warnings) || []);
      return { data: { ex: ex.data, sc: sc.data, caps: caps.data, out: out.data }, meta: { warnings } };
    },
    render: (body, d) => {
      body.append(exhaustionCard(d.ex || {}));
      const rows = (d.sc && d.sc.rows) || [];
      if (rows.length) {
        body.append(scorecardTable(d.sc));
        const chart = h('div', { class: 'grid' });
        body.append(chart);
        mountCharts(chart, [calibrationCard(rows)]);
        body.append(intervalsCard(rows));
      } else {
        body.append(card({ title: t('Scorecard'), body: emptyState({ icon: 'bar-chart', title: t('No scorecard available'), body: t('The scorecard needs hourly usage history.'), compact: true }) }));
      }
      body.append(capsCard(d.caps));
      const outcome = outcomesCard(d.out);
      if (outcome.build) {
        const grid = h('div', { class: 'grid' });
        body.append(grid);
        mountCharts(grid, [outcome]);
      } else {
        body.append(outcome);
      }
      return null;
    },
  });
}
