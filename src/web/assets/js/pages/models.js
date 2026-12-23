/**
 * Models & Tokens: auto-discovered model catalog with per-model token and cost tracking.
 */
import { h, append, mount } from '../core/dom.js';
import { t } from '../core/i18n.js';
import { fmt, isNum, DASH } from '../core/format.js';
import { api, isAbort } from '../core/api.js';
import { store, on, isAdmin, setRange, rangeParams } from '../core/state.js';
import {
  pageHeader, kpi, card, dataTable, badge, button, banner, segmented, dateRangeControl, openDrawer, openModal,
  switchInput, toast, progress, stat, chip, setBusy, tagMatrix, tagLegend, warningsNotice, listCell, skeleton,
  errorState, emptyState, userCell, kv,
} from '../core/components.js';
import { errorText } from '../core/messages.js';
import { lineChart, barChart, donutChart, proportionBar, fromTimeline, colorAt, TONES } from '../core/charts.js';
import {
  pageFlow, fetchRange, rangeText, chartCard, mountCharts, openUserDrawer, surfaceMatrix, surfaceLegend,
  extractQuota, quotaBadge, quotaCostCell, costBasisBadge, quotaMiniBar, quotaDetailTip, meteringColumns, meteringLine, withMetering,
} from './_shared.js';

const SOURCE_LABELS = { billing: 'Billing', monitoring: 'Monitoring', antigravity: 'Antigravity', logs: 'Usage logs (Caps API)' };
const sourceItems = () => [
  { key: 'billing', short: 'BIL', label: t('Billing') },
  { key: 'monitoring', short: 'MON', label: t('Monitoring') },
  { key: 'antigravity', short: 'AG', label: 'Antigravity' },
  { key: 'logs', short: 'LOG', label: t('Usage logs (Caps API)') },
];
const MEASURE_LABELS = {
  input_tokens: 'Input tokens', output_tokens: 'Output tokens', cached_tokens: 'Cached tokens', tokens: 'Tokens',
  images: 'Images', seconds: 'Seconds', characters: 'Characters', requests: 'Requests', other: 'Other',
};

export default async function render(ctx) {
  const actions = h('div', { class: 'row wrap' },
    button({ label: isAdmin() ? t('Manage catalog') : t('View catalog'), icon: 'sliders', onClick: () => openCatalog(ctx) }));
  const header = pageHeader({
    title: t('Models & Tokens'),
    desc: t('Every model discovered in billing, Cloud Monitoring and Antigravity telemetry. New model series are detected and tracked automatically.'),
    actions,
  });
  await pageFlow(ctx, {
    header,
    kpiCount: 6,
    fetcher: () => fetchRange(ctx, '/api/v1/models/usage'),
    render: (body, d) => renderPage(ctx, body, d),
  });
}

function modelQuotaSubtext(q, ccy) {
  if (!q || !q.hasSplit) return null;
  if (q.isWaivedOnly) {
    const saved = isNum(q.includedWaivedCost) && q.includedWaivedCost > 0 ? q.includedWaivedCost : q.includedListValue;
    return isNum(saved) && saved > 0
      ? t('Regular {tok} \u00b7 ~{v} saved', { tok: fmt.compact(q.includedTokens), v: fmt.currency(saved, ccy, { precise: true }) })
      : t('Regular {tok} \u00b7 {zero} billed', { tok: fmt.compact(q.includedTokens), zero: fmt.currency(0, ccy) });
  }
  if (q.isWaivedMixed) {
    const parts = [];
    if (q.includedTokens > 0 || q.includedRequests > 0) parts.push(t('Regular {tok} ({zero})', { tok: fmt.compact(q.includedTokens), zero: fmt.currency(0, ccy) }));
    if (q.overageTokens > 0 || q.overageRequests > 0 || (isNum(q.overageCost) && q.overageCost > 0)) {
      const ovDisp = isNum(q.overageCost) ? fmt.currency(q.overageCost, ccy, { precise: true }) : DASH;
      parts.push(t('Overage {tok} ({v})', { tok: fmt.compact(q.overageTokens), v: ovDisp }));
    }
    return parts.length ? parts.join(' \u00b7 ') : null;
  }
  if (q.hasOverage) {
    const regDisp = isNum(q.includedBilledCost) ? fmt.currency(q.includedBilledCost, ccy, { precise: true }) : null;
    const ovDisp = isNum(q.overageCost) ? fmt.currency(q.overageCost, ccy, { precise: true }) : null;
    return regDisp && ovDisp
      ? t('Regular {reg} ({rv}) \u00b7 Overage {ov} ({ovv})', { reg: fmt.compact(q.includedTokens), rv: regDisp, ov: fmt.compact(q.overageTokens), ovv: ovDisp })
      : t('Regular {reg} \u00b7 Overage {ov}', { reg: fmt.compact(q.includedTokens), ov: fmt.compact(q.overageTokens) });
  }
  return isNum(q.includedBilledCost)
    ? t('Regular {tok} ({v})', { tok: fmt.compact(q.includedTokens), v: fmt.currency(q.includedBilledCost, ccy, { precise: true }) })
    : t('Regular {tok} \u00b7 billed', { tok: fmt.compact(q.includedTokens) });
}

function modelCostDisplay(m, ccy, maxCost) {
  const q = extractQuota(m);
  const basisEl = q && q.hasSplit ? quotaBadge(m.costBasis, q) : costBasisBadge(m.costBasis, q);
  const sub = modelQuotaSubtext(q, ccy);
  const amountText = isNum(m.cost) ? fmt.currency(m.cost, ccy) : DASH;
  const barVal = isNum(m.cost) && maxCost > 0 ? m.cost / maxCost : 0;
  const tip = q && q.hasSplit ? quotaDetailTip(q, ccy, { rawCost: m.cost, costPartial: m.costPartial }) : null;
  return h('div', { class: 'cell-stack quota-cost-cell', 'data-tip': tip },
    h('div', { class: 'quota-cost-top' },
      isNum(m.cost) && !(q && q.hasSplit) ? progress(Math.min(1, Math.max(0, barVal))) : null,
      h('span', { class: (q && q.isWaivedOnly) || !isNum(m.cost) ? 'fw-600 text-muted quota-cost-amt' : 'fw-600 quota-cost-amt' }, amountText),
      basisEl),
    q && q.hasSplit ? quotaMiniBar(q, ccy, { tip }) : null,
    sub ? h('span', { class: 'quota-cost-sub' }, sub) : null,
    meteringLine(m));
}

function renderPage(ctx, body, d) {
  const ccy = d.currency || 'USD';
  const totals = d.totals || {};
  const tk = totals.tokens || {};
  const models = d.models || [];
  const enabled = models.filter((m) => m.enabled);
  const fresh = models.filter((m) => m.isNew);
  const invocations = totals.invocations;
  const errorCount = enabled.reduce((a, m) => a + (isNum(m.invocations) && isNum(m.errorRate) ? m.invocations * m.errorRate : 0), 0);

  let mIncTok = 0;
  let mIncVal = 0;
  let mIncBilled = 0;
  let mHasIncBilled = false;
  let mIncWaived = 0;
  let mOvTok = 0;
  let mOvCost = 0;
  let mAnyWaived = false;
  let mAnyBilledReg = false;
  enabled.forEach((m) => {
    const q = extractQuota(m);
    if (!q) return;
    mIncTok += q.includedTokens;
    mOvTok += q.overageTokens;
    if (q.hasIncluded) {
      if (q.excludeIncludedQuota) mAnyWaived = true;
      else mAnyBilledReg = true;
    }
    if (isNum(q.includedListValue)) mIncVal += q.includedListValue;
    if (isNum(q.includedBilledCost)) { mIncBilled += q.includedBilledCost; mHasIncBilled = true; }
    if (isNum(q.includedWaivedCost)) mIncWaived += q.includedWaivedCost;
    if (isNum(q.overageCost)) mOvCost += q.overageCost;
  });
  let spendMeta = null;
  if (isNum(totals.productCost) && totals.productCost > 0) {
    spendMeta = h('span', null, t('Plus {v} in product charges', { v: fmt.currency(totals.productCost, ccy, { compact: true }) }));
  } else if (mIncTok > 0) {
    const mHasOv = mOvTok > 0 || mOvCost > 0;
    const mBar = quotaMiniBar({
      hasIncluded: true,
      hasOverage: mHasOv,
      excludeIncludedQuota: mAnyWaived && !mAnyBilledReg,
      includedTokens: mIncTok,
      overageTokens: mOvTok,
    }, ccy, { kpi: true });
    let spendLine;
    if (mAnyWaived && !mAnyBilledReg) {
      const saved = mIncWaived > 0 ? mIncWaived : mIncVal;
      if (mHasOv) {
        spendLine = saved > 0
          ? t('Included {tok} (~{saved} saved) \u00b7 Overage {ov}', { tok: fmt.compact(mIncTok), saved: fmt.currency(saved, ccy, { precise: true }), ov: fmt.currency(mOvCost, ccy, { precise: true }) })
          : t('Included {tok} ({zero}) \u00b7 Overage {ov}', { tok: fmt.compact(mIncTok), zero: fmt.currency(0, ccy), ov: fmt.currency(mOvCost, ccy, { precise: true }) });
      } else {
        spendLine = saved > 0
          ? t('Regular {tok} ({zero} · ~{v} saved)', { tok: fmt.compact(mIncTok), zero: fmt.currency(0, ccy), v: fmt.currency(saved, ccy, { precise: true }) })
          : t('Regular {tok} ({zero})', { tok: fmt.compact(mIncTok), zero: fmt.currency(0, ccy) });
      }
    } else if (mHasOv) {
      spendLine = mHasIncBilled
        ? t('Regular {tok} ({inc}) \u00b7 Overage {ovTok} ({ov})', { tok: fmt.compact(mIncTok), inc: fmt.currency(mIncBilled, ccy, { precise: true }), ovTok: fmt.compact(mOvTok), ov: fmt.currency(mOvCost, ccy, { precise: true }) })
        : t('Regular {tok} \u00b7 Overage {ovTok}', { tok: fmt.compact(mIncTok), ovTok: fmt.compact(mOvTok) });
    } else {
      spendLine = mHasIncBilled
        ? t('Regular {tok} ({v})', { tok: fmt.compact(mIncTok), v: fmt.currency(mIncBilled, ccy, { precise: true }) })
        : t('Regular {tok} \u00b7 billed', { tok: fmt.compact(mIncTok) });
    }
    spendMeta = h('div', { class: 'cell-stack', style: 'width:100%' }, h('span', null, spendLine), mBar);
  } else if (d.costSource === 'token_estimate') {
    spendMeta = h('span', null, t('Token-estimated ({ccy})', { ccy }));
  }

  if (fresh.length) {
    body.append(banner({
      tone: 'info', iconName: 'spark',
      title: t('{n} new models detected', { n: fresh.length }),
      text: `${fresh.map((m) => m.name).join(', ')} \u2014 ${fresh.every((m) => m.enabled) ? t('automatically enabled for tracking.') : t('awaiting enablement in the model catalog.')}`,
      actions: button({ label: t('Review'), size: 'sm', onClick: () => openCatalog(ctx) }),
    }));
  }

  body.append(h('div', { class: 'kpi-grid' },
    kpi({ label: t('Total tokens'), value: fmt.compact(tk.total), meta: h('span', null, t('Source: {s}', { s: tokenSourceLabel(d.tokenSource) })), tip: t('Input, output and cached tokens across enabled models.') }),
    kpi({ label: t('Input tokens'), value: fmt.compact(tk.input), meta: isNum(tk.total) && tk.total > 0 ? h('span', null, t('{p} of total', { p: fmt.pct((tk.input || 0) / tk.total) })) : null }),
    kpi({ label: t('Output tokens'), value: fmt.compact(tk.output), meta: isNum(tk.total) && tk.total > 0 ? h('span', null, t('{p} of total', { p: fmt.pct((tk.output || 0) / tk.total) })) : null }),
    kpi({
      label: t('Model spend'),
      value: fmt.currency(totals.cost, ccy, { compact: true }),
      meta: spendMeta,
      tip: d.costSource === 'token_estimate'
        ? t('Estimated from observed token usage multiplied by official Google token prices, converted with the synced exchange rate.')
        : t('Billing export cost attributed to model SKUs. SKUs matching the excluded patterns are not counted.'),
    }),
    kpi({ label: t('Models tracked'), value: fmt.int(totals.modelsTracked), meta: h('span', null, t('{n} discovered', { n: fmt.int(totals.modelsDiscovered) })) }),
    kpi({ label: t('Invocations'), value: fmt.compact(invocations), meta: isNum(invocations) && invocations > 0 ? h('span', null, t('{p} error rate', { p: fmt.pct(errorCount / invocations, 2) })) : null, tip: t('Model invocations reported by Cloud Monitoring.') })));

  const row = h('div', { class: 'grid' });
  let metric = 'tokens';
  const trendHost = h('div');
  const buildTrend = () => {
    const tl = metric === 'tokens' ? d.tokenTrend : d.costTrend;
    lineChart(trendHost, {
      ...fromTimeline(tl),
      stacked: true, height: 270,
      yFormat: metric === 'tokens' ? fmt.compact : (v) => fmt.currency(v, ccy, { compact: true }),
      valueFormat: metric === 'tokens' ? fmt.compact : (v) => fmt.currency(v, ccy),
    });
  };
  const toggle = segmented([{ value: 'tokens', label: t('Tokens') }, { value: 'cost', label: t('Cost') }], metric, (v) => { metric = v; buildTrend(); });
  const trendCard = card({ title: t('Usage by model'), subtitle: rangeText(), actions: toggle, body: trendHost, source: tokenSourceLabel(d.tokenSource) });
  trendCard.build = buildTrend;
  trendCard.classList.add('span-8');
  const shareCard = chartCard({
    title: t('Token share'), subtitle: t('Enabled models'),
    build: (host) => donutChart(host, {
      items: enabled.slice().sort((a, b) => ((b.tokens && b.tokens.total) || 0) - ((a.tokens && a.tokens.total) || 0)).slice(0, 8)
        .map((m, i) => ({ label: m.name, value: (m.tokens && m.tokens.total) || 0, color: colorAt(i) })),
      format: fmt.compact, centerValue: fmt.compact(tk.total), centerLabel: t('tokens'), stacked: true, size: 170,
    }),
  });
  shareCard.classList.add('span-4');
  body.append(row);
  mountCharts(row, [trendCard, shareCard]);

  const maxCost = Math.max(...enabled.map((m) => m.cost || 0), 0) || 1;
  const pageRange = { start: store.range.start, end: store.range.end, key: store.range.preset };
  body.append(card({
    title: t('Model catalog usage'),
    subtitle: `${rangeText()} \u00b7 ${t('Select any model to inspect daily & cumulative usage trends.')}`,
    flush: true,
    body: dataTable({
      columns: [
        {
          key: 'name', label: t('Model'),
          render: (m) => h('div', { class: 'cell-stack' },
            h('div', { class: 'row' }, h('span', { class: 'cell-main' }, m.name), m.isNew ? badge(t('New'), 'accent', { size: 'sm' }) : null),
            h('span', { class: 'cell-sub' }, `${m.vendor || t('Partner')} \u00b7 ${m.key}`)),
        },
        { key: 'enabled', label: t('Tracking'), render: (m) => (m.enabled ? badge(t('Enabled'), 'success', { size: 'sm', dot: true }) : badge(t('Disabled'), 'neutral', { size: 'sm' })), value: (m) => (m.enabled ? 1 : 0) },
        { key: 'sources', label: t('Sources'), title: tagLegend(sourceItems()), sortable: false, render: (m) => tagMatrix(sourceItems(), m.sources, { on: t('Reported'), off: t('Not reported') }), csv: (m) => (m.sources || []).join('|') },
        { key: 'input', label: t('Input'), align: 'num', value: (m) => (m.tokens && m.tokens.input) || 0, render: (m) => fmt.compact(m.tokens && m.tokens.input), csv: (m) => (m.tokens && m.tokens.input) || 0 },
        { key: 'output', label: t('Output'), align: 'num', value: (m) => (m.tokens && m.tokens.output) || 0, render: (m) => fmt.compact(m.tokens && m.tokens.output), csv: (m) => (m.tokens && m.tokens.output) || 0 },
        { key: 'cached', label: t('Cached'), align: 'num', value: (m) => (m.tokens && m.tokens.cached) || 0, render: (m) => fmt.compact(m.tokens && m.tokens.cached), csv: (m) => (m.tokens && m.tokens.cached) || 0 },
        { key: 'total', label: t('Total tokens'), align: 'num', value: (m) => (m.tokens && m.tokens.total) || 0, render: (m) => h('span', { class: 'fw-600' }, fmt.compact(m.tokens && m.tokens.total)), csv: (m) => (m.tokens && m.tokens.total) || 0 },
        { key: 'invocations', label: t('Invocations'), align: 'num', format: fmt.compact },
        { key: 'errorRate', label: t('Errors'), align: 'num', render: (m) => (isNum(m.errorRate) ? h('span', { class: m.errorRate > 0.02 ? 'text-danger fw-600' : '' }, fmt.pct(m.errorRate, 2)) : '\u2014') },
        { key: 'cost', label: t('Cost'), align: 'num', render: (m) => modelCostDisplay(m, ccy, maxCost), value: (m) => m.cost || 0, csv: (m) => m.cost },
        ...meteringColumns(models, { exportOnly: true }),
      ],
      rows: d.models === null ? null : models, pageSize: 15, exportName: 'model-usage', initialSort: { key: 'total', dir: 'desc' },
      onRowClick: (m) => openModelDrawer(m, { range: pageRange }),
    }),
  }));
  if (Array.isArray(d.products) && d.products.length) {
    const maxProduct = Math.max(...d.products.map((p) => p.cost || 0), 0) || 1;
    body.append(card({
      title: t('Usage by product'),
      subtitle: t('Products that re-bill model usage under their own billing SKUs, detected automatically. Their tokens are already counted under the underlying models.'),
      flush: true,
      source: t('Cloud Billing export'),
      body: dataTable({
        columns: [
          { key: 'name', label: t('Product'), render: (p) => h('span', { class: 'cell-main' }, p.name) },
          { key: 'models', label: t('Underlying models'), sortable: false, render: (p) => listCell((p.models || []).map((m) => m.name)), csv: (p) => (p.models || []).map((m) => m.key).join('|') },
          { key: 'tokens', label: t('Re-billed tokens'), align: 'num', format: fmt.compact },
          { key: 'cost', label: t('Charges'), align: 'num', render: (p) => h('div', { class: 'share-cell' }, progress((p.cost || 0) / maxProduct), h('span', null, fmt.currency(p.cost, ccy))), value: (p) => p.cost || 0, csv: (p) => p.cost },
        ],
        rows: d.products, searchable: false, pageSize: 10, exportName: 'product-usage', initialSort: { key: 'cost', dir: 'desc' },
      }),
    }));
  }
  return null;
}

function tokenSourceLabel(src) {
  return { monitoring: t('Cloud Monitoring'), billing: t('Cloud Billing export'), mixed: t('Cloud Monitoring and Billing export'), logs: t('Usage logs (Caps API)') }[src] || t('Cloud Billing export');
}

function seriesHasData(tl) {
  return Boolean(tl && Array.isArray(tl.series) && tl.series.some((sr) => (sr.values || []).some((v) => isNum(v) && v > 0)));
}

function openModelDrawer(initialModel, { range } = {}) {
  let activeRange = range && range.start && range.end
    ? { preset: range.key || range.preset || 'custom', start: range.start, end: range.end }
    : { preset: store.range.preset || '14d', start: store.range.start, end: store.range.end };
  let controller = new AbortController();
  let chartMode = null;

  const drawer = openDrawer({
    title: initialModel.name || initialModel.key,
    subtitle: `${initialModel.vendor || t('Partner')} \u00b7 ${initialModel.key}`,
    width: 880,
    content: () => {},
  });

  const headBadges = h('div', { class: 'row wrap' });
  const rangeSpan = h('span', { class: 'cell-sub' });
  const contentHost = h('div', { class: 'drawer-section' });
  const currentRange = () => ({ start: activeRange.start, end: activeRange.end });

  const periodPicker = dateRangeControl({
    getState: () => activeRange,
    scope: 'models',
    onSelect: (next) => {
      if (!next || !next.start || !next.end) return;
      if (next.start === activeRange.start && next.end === activeRange.end && next.preset === activeRange.preset) return;
      activeRange = { preset: next.preset || 'custom', start: next.start, end: next.end };
      fetchDetail();
    },
    compact: true,
    align: 'end',
  });

  mount(drawer.body,
    h('div', { class: 'row wrap drawer-head-row' },
      headBadges,
      h('div', { class: 'drawer-range' }, periodPicker, rangeSpan)),
    contentHost);

  const unsubMonths = on('availableMonths', () => periodPicker.sync());
  drawer.dialog.addEventListener('close', () => {
    controller.abort();
    unsubMonths();
  });

  const renderHead = (m) => {
    const mq = extractQuota(m);
    const basisEl = mq && mq.hasSplit ? quotaBadge(m.costBasis, mq) : costBasisBadge(m.costBasis, mq);
    mount(headBadges,
      m.enabled ? badge(t('Tracking enabled'), 'success', { dot: true }) : badge(t('Tracking disabled'), 'neutral'),
      m.isNew ? badge(t('New'), 'accent') : null,
      basisEl,
      ...(m.sources || []).map((s) => chip(t(SOURCE_LABELS[s] || s))));
    periodPicker.sync();
    rangeSpan.textContent = rangeText(currentRange());
  };

  const renderDetail = (d, warnings) => {
    const m = d.model || initialModel;
    const ccy = d.currency || 'USD';
    const tk = m.tokens || {};
    const pace = d.pace || {};
    const tr = d.trends || {};
    const rng = currentRange();
    const mq = extractQuota(m);
    renderHead(m);

    const blocks = [];
    const notice = warningsNotice(warnings);
    if (notice) blocks.push(notice);

    const avgSub = isNum(pace.dailyAvgTokens)
      ? t('{v} / active day', { v: fmt.compact(pace.dailyAvgTokens) })
      : (isNum(pace.dailyAvgCost) ? t('{v} / active day', { v: fmt.currency(pace.dailyAvgCost, ccy) }) : null);
    const costSub = (mq && mq.hasSplit)
      ? modelQuotaSubtext(mq, ccy)
      : (isNum(m.share) ? t('{p} of model spend', { p: fmt.pct(m.share) }) : null);
    blocks.push(h('div', { class: 'stat-row' },
      stat(t('Input tokens'), fmt.compact(tk.input)),
      stat(t('Output tokens'), fmt.compact(tk.output)),
      stat(t('Cached tokens'), fmt.compact(tk.cached)),
      stat(t('Total tokens'), fmt.compact(tk.total), isNum(pace.dailyAvgTokens) ? t('Avg {v}/day', { v: fmt.compact(pace.dailyAvgTokens) }) : null),
      ...meteringColumns([m]).map((c) => stat(c.label, c.render(m))),
      stat(t('Invocations'), fmt.compact(m.invocations), isNum(m.errorRate) ? t('{p} errors', { p: fmt.pct(m.errorRate, 2) }) : null),
      stat(t('Cost'), fmt.currency(m.cost, ccy), costSub),
      stat(t('Active days'), isNum(pace.activeDays) && isNum(pace.periodDays) ? `${fmt.int(pace.activeDays)} / ${fmt.int(pace.periodDays)}` : DASH, avgSub)));

    if (mq && mq.hasSplit) {
      const savedVal = isNum(mq.includedWaivedCost) && mq.includedWaivedCost > 0 ? mq.includedWaivedCost : mq.includedListValue;
      const barSegs = [
        { label: mq.excludeIncludedQuota ? t('Regular quota ({zero})', { zero: fmt.currency(0, ccy) }) : t('Regular quota'), value: mq.includedTokens, color: mq.excludeIncludedQuota ? TONES.success : TONES.info },
        { label: mq.excludeIncludedQuota ? t('Billable overage') : t('Overage'), value: mq.overageTokens, color: TONES.warning },
      ];
      blocks.push(card({
        title: t('Regular Quota vs Overage'),
        subtitle: mq.excludeIncludedQuota
          ? t('Overage-only mode: seat-included Regular Quota is waived ({zero}); only Overage is billed.', { zero: fmt.currency(0, ccy) })
          : t('Bill-all mode: both Regular Quota and Overage are billed at list price.'),
        body: h('div', { class: 'stack' },
          proportionBar(barSegs),
          kv([
            m.costBasis ? [t('Cost basis'), costBasisBadge(m.costBasis, mq)] : null,
            mq.excludeIncludedQuota
              ? [
                t('Included quota ({zero})', { zero: fmt.currency(0, ccy) }),
                isNum(savedVal) && savedVal > 0
                  ? t('{tok} tokens ({reqs} requests) \u00b7 ~{v} list value saved', { tok: fmt.compact(mq.includedTokens), reqs: fmt.int(mq.includedRequests), v: fmt.currency(savedVal, ccy, { precise: true }) })
                  : t('{tok} tokens ({reqs} requests)', { tok: fmt.compact(mq.includedTokens), reqs: fmt.int(mq.includedRequests) }),
              ]
              : [
                t('Regular quota (billed)'),
                isNum(mq.includedBilledCost)
                  ? t('{tok} tokens ({reqs} requests) \u00b7 {v}', { tok: fmt.compact(mq.includedTokens), reqs: fmt.int(mq.includedRequests), v: fmt.currency(mq.includedBilledCost, ccy, { precise: true }) })
                  : t('{tok} tokens ({reqs} requests)', { tok: fmt.compact(mq.includedTokens), reqs: fmt.int(mq.includedRequests) }),
              ],
            mq.hasOverage ? [
              mq.excludeIncludedQuota ? t('Billable overage') : t('Overage (billed)'),
              t('{tok} tokens ({reqs} requests) \u00b7 {v}', { tok: fmt.compact(mq.overageTokens), reqs: fmt.int(mq.overageRequests), v: fmt.currency(mq.overageCost || 0, ccy, { precise: true }) }),
            ] : null,
          ])),
      }));
    }

    if (!d.hasUsage) {
      blocks.push(card({
        body: emptyState({
          icon: 'bar-chart', compact: true,
          title: t('No usage recorded for this model in this period.'),
          body: t('Switch the period above to inspect another month or rolling window.'),
        }),
      }));
    } else {
      const hasTok = seriesHasData(tr.tokens);
      const hasCost = seriesHasData(tr.cost);
      const hasCumTok = seriesHasData(tr.cumulativeTokens);
      const hasCumCost = seriesHasData(tr.cumulativeCost);
      const hasInv = seriesHasData(tr.invocations);

      const modeOpts = [];
      if (hasTok) modeOpts.push({ value: 'tokens', label: t('Daily tokens') });
      if (hasCumTok || hasCumCost) modeOpts.push({ value: 'cumulative', label: t('Cumulative') });
      if (hasCost) modeOpts.push({ value: 'cost', label: t('Daily cost') });
      if (hasInv) modeOpts.push({ value: 'invocations', label: t('Invocations') });

      if (modeOpts.length) {
        if (!chartMode || !modeOpts.some((o) => o.value === chartMode)) {
          chartMode = hasTok ? 'tokens' : (hasCost ? 'cost' : modeOpts[0].value);
        }
        const chartHost = h('div');
        const drawChart = () => {
          if (chartMode === 'tokens') {
            const tl = tr.tokens;
            const costSr = tr.cost && (tr.cost.series || [])[0];
            const palette = { input: TONES.info, output: TONES.violet, cached: TONES.teal, total: TONES.violet };
            const labels = { input: t('Input tokens'), output: t('Output tokens'), cached: t('Cached tokens'), total: t('Total tokens') };
            barChart(chartHost, {
              buckets: tl.buckets, granularity: tl.granularity, height: 240, stacked: true,
              series: (tl.series || []).map((sr) => ({ key: sr.key, name: labels[sr.key] || sr.name, values: sr.values, color: palette[sr.key] || TONES.violet })),
              yFormat: fmt.compact, valueFormat: fmt.compact,
              tooltipExtra: costSr ? (i) => (isNum(costSr.values[i]) && costSr.values[i] > 0 ? [{ name: t('Cost'), color: TONES.warning, value: fmt.currency(costSr.values[i], ccy) }] : null) : null,
            });
          } else if (chartMode === 'cumulative') {
            const useTokens = hasCumTok;
            const tl = useTokens ? tr.cumulativeTokens : tr.cumulativeCost;
            const sr = (tl.series || [])[0] || { key: 'cum', values: [] };
            const costCumSr = useTokens && tr.cumulativeCost && (tr.cumulativeCost.series || [])[0];
            lineChart(chartHost, {
              buckets: tl.buckets, granularity: tl.granularity, height: 240, dots: tl.buckets.length <= 31,
              series: [{ key: sr.key, name: useTokens ? t('Cumulative tokens') : t('Cumulative cost'), values: sr.values, color: useTokens ? TONES.violet : TONES.teal }],
              yFormat: useTokens ? fmt.compact : (v) => fmt.currency(v, ccy, { compact: true }),
              valueFormat: useTokens ? fmt.compact : (v) => fmt.currency(v, ccy),
              tooltipExtra: costCumSr ? (i) => (isNum(costCumSr.values[i]) ? [{ name: t('Cumulative cost'), color: TONES.teal, value: fmt.currency(costCumSr.values[i], ccy) }] : null) : null,
            });
          } else if (chartMode === 'cost') {
            const tl = tr.cost;
            const sr = (tl.series || [])[0] || { key: 'cost', values: [] };
            barChart(chartHost, {
              buckets: tl.buckets, granularity: tl.granularity, height: 240,
              series: [{ key: 'cost', name: t('Cost'), values: sr.values, color: TONES.teal }],
              yFormat: (v) => fmt.currency(v, ccy, { compact: true }),
              valueFormat: (v) => fmt.currency(v, ccy),
            });
          } else if (chartMode === 'invocations') {
            const tl = tr.invocations;
            const palette = { invocations: TONES.info, errors: TONES.danger };
            const labels = { invocations: t('Invocations'), errors: t('Errors') };
            barChart(chartHost, {
              buckets: tl.buckets, granularity: tl.granularity, height: 240,
              series: (tl.series || []).map((sr) => ({ key: sr.key, name: labels[sr.key] || sr.name, values: sr.values, color: palette[sr.key] || TONES.info })),
              yFormat: fmt.compact, valueFormat: fmt.int, integer: true,
            });
          }
        };
        const modeSeg = modeOpts.length > 1
          ? segmented(modeOpts, chartMode, (v) => { chartMode = v; drawChart(); }, { label: t('Metric') })
          : null;
        blocks.push(card({
          title: t('Usage over time'),
          subtitle: rangeText(rng),
          actions: modeSeg,
          source: tokenSourceLabel(d.tokenSource),
          body: chartHost,
        }));
        requestAnimationFrame(() => { if (chartHost.isConnected) drawChart(); });
      }

      if (m.otherUsage && m.otherUsage.length) {
        blocks.push(card({
          title: t('Other usage units'),
          body: h('div', { class: 'chips' }, m.otherUsage.map((u) => chip(`${fmt.compact(u.amount)} ${u.unit}`))),
        }));
      }

      if (Array.isArray(d.topUsers) && d.topUsers.length) {
        blocks.push(card({
          title: t('Top users'),
          subtitle: t('People using this model during {range}', { range: fmt.dateRange(rng.start, rng.end) }),
          flush: true,
          body: dataTable({
            columns: [
              { key: 'email', label: t('User'), render: (u) => userCell(u.email) },
              { key: 'surfaces', label: t('Surfaces'), title: surfaceLegend(), sortable: false, render: (u) => surfaceMatrix(u.surfaces), csv: (u) => (u.surfaces || []).join('|') },
              { key: 'requests', label: t('Requests'), align: 'num', format: fmt.int },
              { key: 'tokens', label: t('Total tokens'), align: 'num', render: (u) => h('span', { class: 'fw-600' }, fmt.compact(u.tokens)), value: (u) => u.tokens || 0 },
              {
                key: 'cost', label: t('Estimated cost'), align: 'num',
                render: (u) => {
                  const uq = extractQuota(u);
                  if (uq && uq.hasSplit) return withMetering(quotaCostCell(u, u.currency || ccy, { showSub: true, costField: 'cost' }), u);
                  const b = costBasisBadge(u.costBasis, uq);
                  return withMetering(isNum(u.cost)
                    ? h('div', { class: 'quota-cost-top' }, h('span', { class: 'fw-600 tabular' }, fmt.currency(u.cost, u.currency || ccy, { precise: true })), b)
                    : (b || h('span', null, DASH)), u);
                },
                value: (u) => u.cost || 0,
              },
              ...meteringColumns(d.topUsers, { exportOnly: true }),
            ],
            rows: d.topUsers, pageSize: 8, searchable: d.topUsers.length > 8, exportName: `users-${m.key}`, initialSort: { key: 'tokens', dir: 'desc' },
            onRowClick: (u) => u.uid && openUserDrawer(u.uid, { email: u.email, range: { ...rng, key: activeRange.preset }, scope: 'users' }),
          }),
        }));
      }

      blocks.push(card({
        title: t('Billing SKUs'), subtitle: t('Raw SKUs grouped into this model'), flush: true,
        body: dataTable({
          columns: [
            { key: 'sku', label: t('SKU'), render: (r) => h('div', { class: 'cell-stack' }, h('span', { class: 'cell-main' }, r.priceSource === 'server_reported' ? `${m.name} \u2014 ${t('Google-logged cost')}` : r.sku), h('span', { class: 'cell-sub' }, r.service || '')) },
            { key: 'measure', label: t('Measure'), render: (r) => badge(t(MEASURE_LABELS[r.measure] || r.measure), 'neutral', { size: 'sm' }) },
            { key: 'amount', label: t('Usage'), align: 'num', render: (r) => `${fmt.compact(r.amount)} ${r.unit || ''}`, value: (r) => r.amount },
            { key: 'cost', label: t('Cost'), align: 'num', render: (r) => fmt.currency(r.cost, ccy, { precise: true }), value: (r) => r.cost },
          ],
          rows: m.skus || [], pageSize: 12, searchable: (m.skus || []).length > 8, exportName: `skus-${m.key}`, initialSort: { key: 'cost', dir: 'desc' },
          emptyText: t('No billing SKUs were mapped to this model in the period.'),
        }),
      }));
    }

    mount(contentHost, blocks);
  };

  function fetchDetail() {
    controller.abort();
    controller = new AbortController();
    const reqController = controller;
    const rng = currentRange();
    renderHead(initialModel);
    mount(contentHost, skeleton('lines'), skeleton('block'));
    api.get('/api/v1/models/detail', rangeParams({ model: initialModel.key, start: rng.start, end: rng.end }), { signal: reqController.signal })
      .then((res) => {
        if (reqController !== controller || !drawer.dialog.isConnected) return;
        renderDetail(res.data || {}, res.meta && res.meta.warnings);
      })
      .catch((err) => {
        if (isAbort(err) || reqController !== controller || !drawer.dialog.isConnected) return;
        mount(contentHost, card({ body: errorState(err, { onRetry: () => fetchDetail() }) }));
      });
  }

  fetchDetail();
  return drawer;
}

async function openCatalog(ctx) {
  if (document.querySelector('dialog.model-catalog-modal')) return;
  const admin = isAdmin();
  const ac = new AbortController();
  const m = openModal({
    title: t('Model catalog'),
    subtitle: t('Choose which models are tracked. Models from new Gemini series and partner models are discovered automatically.'),
    wide: true,
    body: (el) => mount(el, h('div', { class: 'loading-row' }, h('span', { class: 'spinner' }), t('Loading catalog'))),
    onClose: () => ac.abort(),
  });
  m.dialog.classList.add('model-catalog-modal');
  let catalog;
  let warnings = [];
  let existingDisabled = null;
  let settingsFailed = false;
  let settingsErr = null;
  try {
    const [cRes, sOut] = await Promise.all([
      api.get('/api/v1/models/catalog', null, { signal: ac.signal }),
      admin
        ? api.get('/api/v1/settings', null, { signal: ac.signal })
          .then((res) => ({ ok: true, res }))
          .catch((err) => ({ ok: false, err }))
        : Promise.resolve({ ok: true, res: null }),
    ]);
    if (ac.signal.aborted || !m.dialog.isConnected) return;
    catalog = cRes.data || {};
    warnings = (cRes.meta && cRes.meta.warnings) || [];
    if (admin) {
      if (!sOut.ok || !sOut.res || !sOut.res.data) {
        if (sOut.err && isAbort(sOut.err)) return;
        settingsFailed = true;
        settingsErr = sOut.err || null;
      } else {
        const eff = sOut.res.data.effective;
        existingDisabled = (eff && eff.model_catalog && Array.isArray(eff.model_catalog.disabled_models)) ? eff.model_catalog.disabled_models : [];
      }
    }
  } catch (err) {
    if (isAbort(err) || ac.signal.aborted || !m.dialog.isConnected) return;
    mount(m.body, banner({ tone: 'danger', title: t('Catalog unavailable'), text: errorText(err) }));
    m.dialog.append(h('div', { class: 'modal-footer' }, button({ label: t('Close'), variant: 'primary', onClick: () => m.close() })));
    return;
  }
  const canEdit = admin && !settingsFailed;
  const models = Array.isArray(catalog.models) ? catalog.models : null;
  const state = new Map((models || []).map((x) => [x.key, Boolean(x.enabled)]));
  let autoEnable = Boolean(catalog.autoEnableNewModels);
  const autoSwitch = switchInput({ checked: autoEnable, disabled: !canEdit, label: t('Automatically enable new models'), onChange: (v) => { autoEnable = v; } });
  const stopRowClick = (el) => { el.addEventListener('click', (e) => e.stopPropagation()); return el; };
  mount(m.body,
    warningsNotice(warnings),
    settingsFailed ? banner({
      tone: 'danger',
      title: t('Settings unavailable'),
      text: settingsErr
        ? `${t('Existing disabled models could not be loaded, so saving is disabled to avoid re-enabling hidden models.')} (${errorText(settingsErr)})`
        : t('Existing disabled models could not be loaded, so saving is disabled to avoid re-enabling hidden models.'),
    }) : null,
    h('div', { class: 'card' },
      h('div', { class: 'setting-row' },
        h('div', { class: 'setting-info' }, h('div', { class: 'setting-title' }, t('Automatically enable new models')), h('div', { class: 'setting-desc' }, t('When a new model series appears in billing or telemetry it starts being tracked immediately.'))),
        h('div', { class: 'setting-control' }, autoSwitch)),
      h('div', { class: 'setting-row' },
        h('div', { class: 'setting-info' }, h('div', { class: 'setting-title' }, t('Excluded SKUs')), h('div', { class: 'setting-desc' }, t('These SKU patterns are never tracked.'))),
        h('div', { class: 'setting-control' }, h('div', { class: 'chips' }, (catalog.excludedSkuPatterns || []).map((p) => chip(p)))))),
    models ? dataTable({
      columns: [
        { key: 'name', label: t('Model'), render: (x) => h('div', { class: 'cell-stack' }, h('div', { class: 'row' }, h('span', { class: 'cell-main' }, x.name), x.isNew ? badge(t('New'), 'accent', { size: 'sm' }) : null), h('span', { class: 'cell-sub cell-mono' }, x.key)) },
        { key: 'vendor', label: t('Vendor') },
        { key: 'firstSeen', label: t('First seen'), render: (x) => (x.firstSeen ? fmt.date(x.firstSeen, 'long') : DASH) },
        { key: 'sources', label: t('Sources'), title: tagLegend(sourceItems()), sortable: false, render: (x) => tagMatrix(sourceItems(), x.sources, { on: t('Reported'), off: t('Not reported') }) },
        {
          key: 'enabled', label: t('Tracked'), align: 'center', value: (x) => (state.get(x.key) ? 1 : 0),
          render: (x) => stopRowClick(switchInput({ checked: state.get(x.key), disabled: !canEdit, label: x.name, onChange: (v) => state.set(x.key, v) })),
        },
      ],
      rows: models, pageSize: 12, initialSort: { key: 'name', dir: 'asc' },
      emptyText: t('No models were discovered in the last 90 days.'),
      onRowClick: (x) => { m.close(); openModelDrawer(x, { range: { start: store.range.start, end: store.range.end, key: store.range.preset } }); },
    }) : banner({ tone: 'warning', title: t('Model list unavailable'), text: t('The model sources could not be read, so per-model tracking cannot be changed right now. Existing choices are preserved.') }));
  const save = button({ label: t('Save catalog'), variant: 'primary', disabled: !canEdit });
  const cancel = button({ label: admin ? t('Cancel') : t('Close'), onClick: () => m.close() });
  const footer = h('div', { class: 'modal-footer' }, admin ? null : h('span', { class: 'muted spacer' }, t('Only administrators can change the catalog.')), cancel, admin ? save : null);
  m.dialog.append(footer);
  save.addEventListener('click', async () => {
    if (settingsFailed || !Array.isArray(existingDisabled)) return;
    setBusy(save, true, t('Saving'));
    try {
      const values = { auto_enable_new_models: autoEnable };
      if (models) {
        // Keep disabled keys that are not in the visible list so they are not silently re-enabled.
        const listed = new Set(models.map((x) => x.key));
        const kept = existingDisabled.filter((k) => !listed.has(k));
        const disabledNow = [...state.entries()].filter(([, v]) => !v).map(([k]) => k);
        values.disabled_models = [...new Set([...kept, ...disabledNow])];
      }
      await api.post('/api/v1/settings', { section: 'model_catalog', values });
      toast({ title: t('Model catalog saved'), tone: 'success' });
      m.close();
      if (!ctx.signal.aborted) ctx.rerender();
    } catch (err) {
      setBusy(save, false);
      toast({ title: t('Save failed'), text: errorText(err), tone: 'danger' });
    }
  });
}
