/**
 * Shared helpers for pages.
 */
import { h, mount, append } from '../core/dom.js';
import { icon } from '../core/icons.js';
import { t } from '../core/i18n.js';
import { fmt, change, isNum, DASH, getTimezone, readableContent, clientLabel } from '../core/format.js';
import { api, isAbort } from '../core/api.js';
import { store, on, rangeParams, computeRange, availableMonthsFor, monthRange, today, isAdmin, session } from '../core/state.js';
import {
  card, kpi, kpiSkeleton, warningsNotice, errorState, skeleton, openDrawer, openModal, avatar, badge, statusBadge, dataTable,
  confirmDialog, toast, button, setBusy, codeBlock, kv, emptyState, banner, stat, tagMatrix, tagLegend, segmented, selectInput, dropdownSelect, dateRangeControl, chip, progress, requireAdmin,
} from '../core/components.js';
import { errorText, serverText, writeErrorToast } from '../core/messages.js';
import { lineChart, barChart, donutChart, fromTimeline, colorAt, TONES, chartEmpty } from '../core/charts.js';
import {
  ON_LIMIT_LABELS, blockAccount, editAccountCap, editPersonCapModal, identityBadges, isAccountEmail, postAction,
  postConfirmed, protectedReason, serviceNames, unblockAccount, unmeteredNote,
} from './_accounts.js';

export function rangeText(range = null) {
  const r = range && range.start && range.end ? range : store.range;
  const g = store.granularity === 'week' ? t('Weekly') : t('Daily');
  return `${fmt.dateRange(r.start, r.end)} \u00b7 ${g}`;
}

export function deltaOf(metric) {
  if (!metric || typeof metric !== 'object') return null;
  return change(metric.value, metric.previous);
}

export function val(metric) {
  if (metric === null || metric === undefined) return null;
  if (typeof metric === 'object') return metric.value;
  return metric;
}

/** Fetch a range-based endpoint with standard params and abort signal. */
export function fetchRange(ctx, path, extra = {}) {
  const params = rangeParams(extra);
  if (ctx && ctx.refresh) {
    params.refresh = '1';
    params.fresh = '1';
  }
  return api.get(path, params, { signal: ctx && ctx.signal });
}

/** Render a page-level skeleton (KPIs + blocks) while the main payload loads. */
export function pageSkeleton(kpiCount = 4, blocks = 2) {
  return h('div', { class: 'stack-lg' },
    h('div', { class: 'kpi-grid' }, Array.from({ length: kpiCount }, kpiSkeleton)),
    h('div', { class: 'grid' }, Array.from({ length: blocks }, () => {
      const c = card({ title: h('span', { class: ['skeleton', 'skeleton-line'] }), body: skeleton('block') });
      c.classList.add('span-6');
      return c;
    })));
}

/**
 * Standard page flow: header -> skeleton -> fetch -> render(content) or error state.
 * Returns whatever `render` returns (cleanup function).
 */
export async function pageFlow(ctx, { header, fetcher, render, kpiCount = 4, blocks = 2 }) {
  const body = h('div', { class: 'stack-lg' });
  mount(ctx.root, header, body);
  mount(body, pageSkeleton(kpiCount, blocks));
  try {
    const res = await fetcher();
    if (ctx.signal.aborted) return null;
    mount(body);
    const safeRes = res || {};
    const notice = warningsNotice(safeRes.meta && safeRes.meta.warnings);
    if (notice) body.append(notice);
    return render(body, safeRes.data || {}, safeRes.meta);
  } catch (err) {
    if (isAbort(err) || ctx.signal.aborted) return null;
    mount(body, card({ body: errorState(err, { onRetry: () => ctx.rerender() }) }));
    return null;
  }
}

export function chartCard({ title, subtitle, source, actions, height = 240, build, cls }) {
  const host = h('div');
  const c = card({ title, subtitle, source, actions, body: host, cls });
  c.chartHost = host;
  c.build = () => {
    build(host);
    if (!host.firstChild) {
      mount(host, chartEmpty(null, { unavailable: true, height }));
    }
  };
  return c;
}

/** Mount chart cards into a grid, then build charts once attached (accurate widths). */
export function mountCharts(container, cards) {
  append(container, cards);
  requestAnimationFrame(() => {
    if (!container.isConnected) return;
    cards.forEach((c) => { if (c.build) c.build(); });
  });
}

export function currencyFmt(currency) {
  return (v) => fmt.currency(v, currency);
}

export function currencyCompact(currency) {
  return (v) => fmt.currency(v, currency, { compact: true });
}

export function emailOrUnattributed(email) {
  return email || t('Unattributed');
}

const SURFACE_LABELS = {
  gemini_enterprise: 'Gemini Enterprise',
  notebooklm: 'Gemini Notebook',
  antigravity: 'Antigravity',
  agent_platform: 'Gemini Platform',
};

export function surfaceChips(list) {
  return h('div', { class: 'chips' }, (list || []).map((sf) => h('span', { class: 'chip' }, SURFACE_LABELS[sf] || sf)));
}

const SURFACE_ITEMS = [
  { key: 'gemini_enterprise', short: 'GE', label: 'Gemini Enterprise' },
  { key: 'notebooklm', short: 'NB', label: 'Gemini Notebook' },
  { key: 'antigravity', short: 'AG', label: 'Antigravity' },
  { key: 'agent_platform', short: 'AP', label: 'Gemini Platform' },
];

/** Legend text for the compact surface matrix (used as a column header tooltip). */
export function surfaceLegend() {
  return tagLegend(SURFACE_ITEMS);
}

/** Fixed-order on/off service tags for dense tables. Unknown surfaces are appended. */
export function surfaceMatrix(list) {
  return tagMatrix(SURFACE_ITEMS, list);
}

export const IAM_STATE_COLORS = {
  ENFORCEABLE_ALLOWED: TONES.success,
  CAPPED_BY_TOOL: TONES.warning,
  BLOCKED_BY_ADMIN: TONES.danger,
  NOT_ENFORCEABLE: TONES.info,
  NO_ACCESS: TONES.neutral,
  UNKNOWN: TONES.slate,
};

export const IAM_STATE_LABELS = {
  ENFORCEABLE_ALLOWED: 'Enforceable',
  CAPPED_BY_TOOL: 'Capped by policy',
  BLOCKED_BY_ADMIN: 'Blocked by admin',
  NOT_ENFORCEABLE: 'Not enforceable',
  NO_ACCESS: 'No access',
  UNKNOWN: 'Unknown',
};

export const REMEDIATION = {
  PRIVILEGED_ROLE: 'The user holds a privileged role (for example Owner, Editor or Discovery Engine Admin) that implicitly grants access. Reduce the privileged role before applying per-user enforcement.',
  OTHER_ACCESS_ROLE: 'Another role grants Antigravity access. Remove it, or add it to the managed access roles in Settings > Governance policy.',
  GROUP_GRANT_PRESENT: 'Access is granted through a Google Group or domain binding. Remove the user from the group, or replace the group binding with individual user bindings.',
  INHERITED_BINDING: 'Access is inherited from a folder or organization IAM policy. Adjust the ancestor policy to enforce limits for this user.',
  CONFLICTING_BINDINGS: 'The user has both the access role and a marker role, or conditional bindings. Resolve the conflicting bindings manually.',
  POLICY_UNREADABLE: 'The project IAM policy could not be read. Grant the control plane identity resourcemanager.projects.getIamPolicy.',
  ANCESTOR_UNCHECKED: 'Folder or organization policies could not be verified. Grant the control plane identity read access to ancestor IAM policies.',
  WORKFORCE_IDENTITY: 'The user signs in through Workforce Identity Federation (an external identity provider). Usage and cost are counted, but per-user caps cannot act on workforce principals. Restrict access through the identity provider or the workforce pool bindings.',
  CAPS_API_UNAVAILABLE: 'The Caps API could not be read, so the cap state of this person is unknown. Check the Caps API on the Health page.',
};

export function reasonLabel(reason) {
  const map = {
    PRIVILEGED_ROLE: 'Privileged role', OTHER_ACCESS_ROLE: 'Other access role', GROUP_GRANT_PRESENT: 'Group or domain grant',
    INHERITED_BINDING: 'Inherited binding', CONFLICTING_BINDINGS: 'Conflicting bindings', POLICY_UNREADABLE: 'Policy unreadable', ANCESTOR_UNCHECKED: 'Ancestors unchecked',
    WORKFORCE_IDENTITY: 'Workforce identity', CAPS_API_UNAVAILABLE: 'Caps API unavailable',
  };
  return reason ? t(map[reason] || reason) : null;
}

export function iamBadge(iam, { surfaceContext } = {}) {
  if (!iam || !iam.state) return badge(DASH, 'neutral', { size: 'sm' });
  if (iam.aiBlocked && iam.aiBlocked.active) {
    const b = statusBadge('ALL_AI_BLOCKED', { size: 'sm' });
    b.title = t('All project AI IAM roles and dashboard sign-in are blocked.');
    return b;
  }
  if (surfaceContext === 'users' && iam.state === 'BLOCKED_BY_ADMIN') {
    const b = badge(t('Antigravity blocked'), 'warning', { dot: true, size: 'sm' });
    b.title = t('Only Antigravity (businessaicode.*) is blocked; Gemini Enterprise web access remains enabled.');
    return b;
  }
  const b = statusBadge(iam.state, { size: 'sm' });
  if (iam.reason) b.title = reasonLabel(iam.reason);
  return b;
}

/* ------------------------------------------------------------------ per-user model + cost helpers */

function _formatModelMoney(amount, ccy) {
  if (!isNum(amount)) return DASH;
  return fmt.currency(amount, ccy || 'USD', { precise: true });
}

/** Normalizes unified quota breakdown fields from a user row, totals object, model row, or per-model row. */
export function extractQuota(obj) {
  if (!obj || typeof obj !== 'object') return null;
  const qb = obj.quotaBreakdown && typeof obj.quotaBreakdown === 'object' ? obj.quotaBreakdown : obj;
  const incObj = qb.included && typeof qb.included === 'object' ? qb.included : null;
  const ovObj = qb.overage && typeof qb.overage === 'object' ? qb.overage : null;

  const incReqs = isNum(incObj && incObj.requests) ? incObj.requests : (isNum(qb.includedRequests) ? qb.includedRequests : 0);
  const incTok = isNum(incObj && incObj.tokens) ? incObj.tokens : (isNum(qb.includedTokens) ? qb.includedTokens : 0);
  const incVal = isNum(incObj && incObj.listValue) ? incObj.listValue : (isNum(qb.includedListValue) ? qb.includedListValue : null);
  const incBilledRaw = isNum(incObj && incObj.billedCost) ? incObj.billedCost : (isNum(qb.includedBilledCost) ? qb.includedBilledCost : null);
  const incWaivedRaw = isNum(incObj && incObj.waivedCost) ? incObj.waivedCost : (isNum(qb.includedWaivedCost) ? qb.includedWaivedCost : null);

  const ovReqs = isNum(ovObj && ovObj.requests) ? ovObj.requests : (isNum(qb.overageRequests) ? qb.overageRequests : 0);
  const ovTok = isNum(ovObj && ovObj.tokens) ? ovObj.tokens : (isNum(qb.overageTokens) ? qb.overageTokens : 0);
  const ovListVal = isNum(ovObj && ovObj.listValue) ? ovObj.listValue : (isNum(qb.overageListValue) ? qb.overageListValue : null);
  const fallbackCost = isNum(obj.estimatedCost) ? obj.estimatedCost : (isNum(obj.cost) ? obj.cost : null);
  const explicitOvCost = isNum(ovObj && ovObj.billedCost) ? ovObj.billedCost : (isNum(qb.overageCost) ? qb.overageCost : null);

  const basis = obj.costBasis || qb.costBasis || null;
  const hasIncluded = incTok > 0 || incReqs > 0;
  const hasOverageTraffic = ovTok > 0
    || (isNum(explicitOvCost) && explicitOvCost > 0)
    || (ovReqs > 0 && incTok === 0 && !(isNum(incVal) && incVal > 0));

  let excludeIncludedQuota;
  if (typeof qb.excludeIncludedQuota === 'boolean') {
    excludeIncludedQuota = qb.excludeIncludedQuota;
  } else if (qb.mode === 'overage_only' || qb.mode === 'bill_all') {
    excludeIncludedQuota = qb.mode === 'overage_only';
  } else if (typeof obj.quotaWaived === 'boolean') {
    excludeIncludedQuota = obj.quotaWaived;
  } else if (typeof qb.quotaWaived === 'boolean') {
    excludeIncludedQuota = qb.quotaWaived;
  } else {
    excludeIncludedQuota = hasIncluded && (
      basis === 'included_quota'
      || basis === 'mixed'
      || (!hasOverageTraffic && isNum(fallbackCost) && fallbackCost === 0)
    );
  }
  const mode = excludeIncludedQuota ? 'overage_only' : 'bill_all';
  const ovCost = isNum(explicitOvCost)
    ? explicitOvCost
    : ((excludeIncludedQuota || hasOverageTraffic) ? fallbackCost : 0);
  const hasOverage = hasOverageTraffic || (hasIncluded && excludeIncludedQuota && isNum(ovCost) && ovCost > 0);

  const incBilled = isNum(incBilledRaw)
    ? incBilledRaw
    : (excludeIncludedQuota ? 0 : (hasIncluded && !hasOverage ? fallbackCost : incVal));
  const incWaived = isNum(incWaivedRaw)
    ? incWaivedRaw
    : (excludeIncludedQuota && hasIncluded && isNum(incVal) ? incVal : 0);
  const totalBilledCost = isNum(qb.totalBilledCost)
    ? qb.totalBilledCost
    : (isNum(fallbackCost) ? fallbackCost
      : (isNum(incBilled) && isNum(ovCost) ? incBilled + ovCost : (isNum(ovCost) ? ovCost : incBilled)));
  const totalListValue = isNum(qb.totalListValue)
    ? qb.totalListValue
    : (isNum(incVal) && isNum(ovListVal) ? incVal + ovListVal : (isNum(incVal) && !hasOverage ? incVal : null));

  const isWaivedOnly = hasIncluded && excludeIncludedQuota && !hasOverage && !(isNum(ovCost) && ovCost > 0);
  const isWaivedMixed = hasIncluded && excludeIncludedQuota && (hasOverage || (isNum(ovCost) && ovCost > 0));
  const isIncludedOnly = hasIncluded && (excludeIncludedQuota ? isWaivedOnly : !hasOverage);
  const isMixed = hasIncluded && (excludeIncludedQuota ? isWaivedMixed : hasOverage);

  return {
    mode,
    excludeIncludedQuota,
    includedRequests: incReqs,
    includedTokens: incTok,
    includedListValue: incVal,
    includedListPartial: Boolean(qb.includedListPartial),
    includedBilledCost: incBilled,
    includedWaivedCost: incWaived,
    overageRequests: ovReqs,
    overageTokens: ovTok,
    overageListValue: ovListVal,
    overageCost: ovCost,
    totalListValue,
    totalBilledCost,
    costBasis: basis,
    hasIncluded,
    hasOverage,
    isWaivedOnly,
    isWaivedMixed,
    isIncludedOnly,
    isMixed,
    hasSplit: hasIncluded,
  };
}

/** Renders a sleek 2-color horizontal proportion bar for Regular Quota vs Overage usage. */
export function quotaMiniBar(q, ccy = 'USD', { kpi: isKpi = false, tip = null } = {}) {
  if (!q || !q.hasIncluded) return null;
  const useTok = (q.includedTokens || 0) + (q.overageTokens || 0) > 0;
  const regVal = useTok ? (q.includedTokens || 0) : (q.includedRequests || 0);
  const ovVal = q.hasOverage ? (useTok ? (q.overageTokens || 0) : (q.overageRequests || 0)) : 0;
  const total = regVal + ovVal;
  if (total <= 0) return null;
  const regPct = Math.max(0, Math.min(100, (regVal / total) * 100));
  const ovPct = Math.max(0, 100 - regPct);
  const regSeg = h('span', { class: ['quota-mini-seg', q.excludeIncludedQuota ? 'reg-waived' : 'reg-billed'] });
  regSeg.style.setProperty('flex-grow', String(regVal));
  const ovSeg = ovVal > 0 ? h('span', { class: ['quota-mini-seg', 'overage'] }) : null;
  if (ovSeg) ovSeg.style.setProperty('flex-grow', String(ovVal));
  const barTip = tip || t('Regular {rp}% · Overage {op}%', { rp: Math.round(regPct), op: Math.round(ovPct) });
  return h('div', {
    class: ['quota-mini-bar', isKpi ? 'kpi-bar' : ''],
    'data-tip': barTip,
    role: 'img',
    'aria-label': barTip,
  }, regSeg, ovSeg);
}

/** Builds a detailed hover breakdown tooltip for Regular Quota vs Overage and surface spend. */
export function quotaDetailTip(q, ccy = 'USD', { rawCost = null, costPartial = false, surface = null } = {}) {
  const parts = [];
  if (surface && surface !== 'antigravity') {
    parts.push(SURFACE_LABELS[surface] || surface);
  }
  if (q && q.hasIncluded) {
    parts.push(q.excludeIncludedQuota
      ? t('Overage-only mode: Regular Quota waived ({zero})', { zero: fmt.currency(0, ccy) })
      : t('Bill-all mode: Regular Quota & Overage billed'));
    const savedVal = isNum(q.includedWaivedCost) && q.includedWaivedCost > 0 ? q.includedWaivedCost : q.includedListValue;
    const regCost = isNum(q.includedBilledCost) ? q.includedBilledCost : q.includedListValue;
    if (q.excludeIncludedQuota) {
      parts.push(isNum(savedVal) && savedVal > 0
        ? t('Regular quota: {tok} tokens ({reqs} reqs) · {zero} waived (~{v} list value)', {
          tok: fmt.compact(q.includedTokens), reqs: fmt.int(q.includedRequests), zero: fmt.currency(0, ccy), v: _formatModelMoney(savedVal, ccy),
        })
        : t('Regular quota: {tok} tokens ({reqs} reqs) · {zero} waived', {
          tok: fmt.compact(q.includedTokens), reqs: fmt.int(q.includedRequests), zero: fmt.currency(0, ccy),
        }));
    } else {
      parts.push(isNum(regCost)
        ? t('Regular quota: {tok} tokens ({reqs} reqs) · {v}', {
          tok: fmt.compact(q.includedTokens), reqs: fmt.int(q.includedRequests), v: _formatModelMoney(regCost, ccy),
        })
        : t('Regular quota: {tok} tokens ({reqs} reqs)', {
          tok: fmt.compact(q.includedTokens), reqs: fmt.int(q.includedRequests),
        }));
    }
    if (q.hasOverage) {
      parts.push(t('Overage: {tok} tokens ({reqs} reqs) · {v}', {
        tok: fmt.compact(q.overageTokens),
        reqs: fmt.int(q.overageRequests),
        v: isNum(q.overageCost) ? _formatModelMoney(q.overageCost, ccy) : DASH,
      }));
    }
    if (isNum(rawCost) && isNum(q.totalBilledCost) && rawCost - q.totalBilledCost > 0.00005) {
      parts.push(t('Other AI surfaces: {v}', { v: _formatModelMoney(rawCost - q.totalBilledCost, ccy) }));
    }
  }
  if (costPartial) parts.push(t('Some models have no unit price'));
  return parts.length ? parts.join(' \u00b7 ') : null;
}

const REPORTED_TIP = 'Google wrote this cost in the usage log for every call. It already includes regional and long-context rates, so it can differ from tokens times list price.';

/**
 * What the logs say beyond tokens: consumed quota (WTU) and cost that Google recorded, and calls that failed. null when
 * there is nothing to show: an older Caps API reports none of it, and zero is not worth a line under every amount.
 */
export function meteringLine(row) {
  const pm = (row && row.providerMetering) || null;
  const parts = [];
  if (pm && pm.requests > 0) {
    parts.push(h('span', { 'data-tip': t('Recorded by Google in the usage log for {n} calls, included quota as well. In USD.', { n: fmt.int(pm.requests) }) },
      t('{wtu} WTU \u00b7 Google-logged {cost}', { wtu: fmt.compact(pm.wtu), cost: fmt.currency(pm.costUsd, 'USD', { precise: true }) })));
  }
  if (row && isNum(row.failedRequests) && row.failedRequests > 0) {
    parts.push(h('span', { class: 'text-warning', 'data-tip': t('Failed calls are not in the requests, tokens or cost.') }, t('{n} failed', { n: fmt.int(row.failedRequests) })));
  }
  if (!parts.length) return null;
  return h('span', { class: 'cell-sub', 'data-testid': 'metering' }, parts.length > 1 ? [parts[0], ' \u00b7 ', parts[1]] : parts);
}

/** The metering fields of several rows added up; null where no row knows them (an older Caps API). */
export function sumMetering(rows) {
  const list = (Array.isArray(rows) ? rows : []).filter(Boolean);
  const failed = list.map((r) => r.failedRequests).filter(isNum);
  const parts = list.map((r) => r.providerMetering).filter(Boolean);
  const add = (k) => parts.reduce((acc, p) => acc + (Number(p[k]) || 0), 0);
  return {
    failedRequests: failed.length ? failed.reduce((a, b) => a + b, 0) : null,
    providerMetering: parts.length ? { requests: add('requests'), tokens: add('tokens'), wtu: add('wtu'), costUsd: add('costUsd') } : null,
  };
}

/** `cell` with the metering line under it. */
export function withMetering(cell, row) {
  const line = meteringLine(row);
  return line ? h('div', { class: 'cell-stack' }, cell, line) : cell;
}

/** Table columns for the same figures: zero is shown as 0, an unknown value as a dash. [] when no row knows any of them. */
export function meteringColumns(rows, extra = {}) {
  const list = Array.isArray(rows) ? rows : [];
  const num = (key, label, value, format) => ({
    key, label, align: 'num', value, csv: (r) => (isNum(value(r)) ? value(r) : ''), render: (r) => (isNum(value(r)) ? format(value(r)) : h('span', { class: 'text-muted' }, DASH)), ...extra,
  });
  const metered = (name) => (r) => (r.providerMetering ? r.providerMetering[name] : null);
  return [
    ...(list.some((r) => r && isNum(r.failedRequests)) ? [num('failedRequests', t('Failed requests'), (r) => r.failedRequests, fmt.int)] : []),
    ...(list.some((r) => r && r.providerMetering) ? [
      num('wtu', t('WTU used'), metered('wtu'), fmt.int),
      num('googleCost', t('Google-logged cost (USD)'), metered('costUsd'), (v) => fmt.currency(v, 'USD', { precise: true })),
    ] : []),
  ];
}

/** Crisp badge for a model/user costBasis (`billing_export`, `list_price`, `server_reported`, `contract_price`, `included_quota`, `mixed`, `unpriced`). */
export function costBasisBadge(basis, qb = null) {
  const q = qb || null;
  if (q && q.hasSplit) return quotaBadge(basis || q.costBasis, q);
  switch (basis) {
    case 'billing_export':
      return h('span', { class: ['quota-pill', 'waived'], 'data-tip': t('Actual billed amount from Google Cloud Billing export.') }, t('Billing export'));
    case 'contract_price':
      return badge(t('Contract price'), 'accent', { size: 'sm', title: t('Calculated from configured contract or override token prices.') });
    case 'list_price':
      return h('span', { class: ['quota-pill', 'regular'], 'data-tip': t('Estimated from observed token usage at official Google Cloud list prices.') }, t('List price'));
    case 'server_reported':
      return h('span', { class: ['quota-pill', 'regular'], 'data-tip': t(REPORTED_TIP) }, t('Google-logged cost'));
    case 'included_quota':
      if (q && !q.hasIncluded) return null;
      return h('span', { class: ['quota-pill', 'waived'], 'data-tip': t('Covered by Google included regular quota ($0 billed). Only overage usage beyond included quota counts toward cost caps.') }, t('Included quota'));
    case 'mixed':
      return h('span', { class: ['quota-pill', 'mixed'], 'data-tip': t('Combines multiple pricing sources (for example list, contract, or billing export prices).') }, t('Mixed pricing'));
    case 'unpriced':
      return h('span', { class: ['quota-pill', 'overage'], 'data-tip': t('No unit price is configured for this model yet.') }, t('Unpriced'));
    default:
      return null;
  }
}

/** Compact quiet pill explaining Regular Quota vs Overage handling in both `overage_only` ($0 waived) and `bill_all` (billed) modes. */
export function quotaBadge(basis, qb = null) {
  const q = qb || (basis === 'included_quota'
    ? { costBasis: basis, excludeIncludedQuota: true, isWaivedOnly: true, isWaivedMixed: false, isIncludedOnly: true, isMixed: false, hasIncluded: true, hasOverage: false }
    : null);
  if (!q || !q.hasIncluded) return null;
  if (q.isWaivedOnly) {
    const tip = t('Covered by Google included regular quota ($0 billed). Only overage usage beyond included quota counts toward cost caps.');
    return h('span', { class: ['quota-pill', 'waived'], 'data-tip': tip, title: tip }, t('Included quota'));
  }
  if (q.isWaivedMixed) {
    const tip = t('Includes both $0 regular seat quota and billable overage tokens. Only overage cost counts toward cost caps.');
    return h('span', { class: ['quota-pill', 'overage'], 'data-tip': tip, title: tip }, t('Included + Overage'));
  }
  if (!q.excludeIncludedQuota && q.hasIncluded) {
    if (q.hasOverage) {
      const tip = t('Includes both regular seat quota and overage tokens; both are billed at list price (Bill-all mode).');
      return h('span', { class: ['quota-pill', 'regular'], 'data-tip': tip, title: tip }, t('Regular + Overage'));
    }
    const tip = t('Regular seat quota usage billed at list price (Bill-all mode). Turn on included-quota exemption in Edit policy to waive Regular Quota to $0.');
    return h('span', { class: ['quota-pill', 'regular'], 'data-tip': tip, title: tip }, t('Regular quota'));
  }
  return null;
}

/**
 * Renders estimated cost with full Regular Quota vs Overage visibility in BOTH `bill_all` (default: both billed)
 * and `overage_only` (Regular Quota = $0 waived with list value saved; Overage billed) modes.
 */
export function quotaCostCell(row, ccy = 'USD', { showSub = true, costField = null } = {}) {
  if (!row || typeof row !== 'object') return h('span', { class: 'text-muted' }, DASH);
  const cur = row.currency || ccy || 'USD';
  const rawCost = costField ? row[costField] : (isNum(row.estimatedCost) ? row.estimatedCost : row.cost);
  const q = extractQuota(row);
  const tip = quotaDetailTip(q, cur, { rawCost, costPartial: row.costPartial, surface: row.surface });
  const money = (v) => _formatModelMoney(v || 0, cur);
  const total = isNum(rawCost) ? rawCost : (q && q.isWaivedOnly ? 0 : null);
  if (total === null) return h('span', { class: 'text-muted' }, DASH);
  const hasUsage = total > 0 || (row.requests || 0) > 0 || (row.tokens || 0) > 0;
  const amt = h('span', { class: ['qc-amt', hasUsage ? '' : 'muted'] }, `${money(total)}${row.costPartial ? ' *' : ''}`);
  if (!showSub || !q || !q.hasIncluded) {
    return h('div', { class: 'qc-cell', 'data-tip': tip }, amt);
  }
  const parts = [];
  const waived = Boolean(q.excludeIncludedQuota);
  if ((q.includedTokens || 0) > 0 || (q.includedRequests || 0) > 0) {
    const regVal = waived ? 0 : (isNum(q.includedBilledCost) ? q.includedBilledCost : q.includedListValue);
    parts.push(h('span', { class: 'qc-part' },
      h('i', { class: ['qc-dot', waived ? 'waived' : 'regular'], 'aria-hidden': 'true' }),
      `${t('Regular quota')} ${money(regVal)}`));
  }
  if (q.hasOverage) {
    parts.push(h('span', { class: 'qc-part' },
      h('i', { class: ['qc-dot', 'overage'], 'aria-hidden': 'true' }),
      `${t('Overage')} ${money(q.overageCost)}`));
  }
  return h('div', { class: 'qc-cell', 'data-tip': tip },
    amt,
    parts.length ? h('div', { class: 'qc-sub' }, ...parts) : null);
}

/**
 * Compact inline breakdown of a user's models with each model's estimated cost (or call count when
 * token cost is not available). Uses quiet indicator dots + floating hover breakdown instead of
 * noisy per-row chips. Models beyond maxVisible sit inside a native <details> disclosure.
 */
export function modelCostCell(byModel, ccy = 'USD', { maxVisible = 2 } = {}) {
  const list = Array.isArray(byModel) ? byModel.filter((m) => m && m.model) : [];
  if (!list.length) return h('span', { class: 'text-muted' }, DASH);
  const sorted = [...list].sort((a, b) => ((isNum(b.cost) ? b.cost : -1) - (isNum(a.cost) ? a.cost : -1))
    || ((b.tokens || 0) - (a.tokens || 0)));
  const amountOf = (m) => {
    const rowCcy = m.currency || ccy || 'USD';
    if (isNum(m.cost)) return `${_formatModelMoney(m.cost, rowCcy)}${m.costPartial ? ' *' : ''}`;
    return isNum(m.requests) ? t('{n} calls', { n: fmt.int(m.requests) }) : DASH;
  };
  const row = (m) => {
    const surface = m.surface && m.surface !== 'antigravity' ? (SURFACE_LABELS[m.surface] || m.surface) : null;
    const tip = [m.model, surface,
      isNum(m.requests) ? t('{n} requests', { n: fmt.int(m.requests) }) : null,
      isNum(m.tokens) ? t('{n} tokens', { n: fmt.compact(m.tokens) }) : null].filter(Boolean).join(' \u00b7 ');
    const zero = !isNum(m.cost) || m.cost <= 0;
    return h('div', { class: 'mc-row', 'data-tip': tip },
      h('span', { class: 'mc-name' }, m.model),
      h('span', { class: ['mc-amt', zero ? 'muted' : ''] }, amountOf(m)));
  };
  const head = sorted.slice(0, maxVisible).map(row);
  const rest = sorted.slice(maxVisible);
  const more = rest.length
    ? h('span', {
      class: 'mc-more',
      'data-tip': rest.map((m) => `${m.model}  ${amountOf(m)}`).join('\n'),
    }, t('+{n} more models', { n: fmt.int(rest.length) }))
    : null;
  return h('div', { class: 'mc-list' }, ...head, more);
}

const COMPARED_TO_DEFAULT_LABELS = {
  raised: 'Raised',
  lowered: 'Lowered',
  exempt: 'Exempt',
  blocked: 'Blocked',
  mixed: 'Mixed',
  same: 'Default',
};

/** Compact effective policy source + raised/lowered delta pill (degrades to null on legacy v1.4.12). */
export function policySourceBadges(info, { compact = false, showDefault = false } = {}) {
  if (!info || typeof info !== 'object') return null;
  const src = info.effectiveSource || null;
  const cmp = info.comparedToDefault || null;
  const gName = info.matchedGroupName || null;
  const gPrio = isNum(info.matchedGroupPriority) ? info.matchedGroupPriority : null;
  if (!src && !cmp) return null;

  const nodes = [];
  if (src === 'user') {
    const tip = t('Individual user exception overrides group and default policies.');
    nodes.push(h('span', { class: ['quota-pill', 'regular'], 'data-tip': tip }, compact ? t('Override') : t('User override')));
  } else if (src === 'group') {
    const lbl = gName
      ? (isNum(gPrio) ? `#${gPrio} ${gName}` : gName)
      : (isNum(gPrio) ? t('Group #{p}', { p: gPrio }) : t('Group'));
    const tip = gName
      ? t('Effective cap inherited from priority group {g}.', { g: lbl })
      : t('Effective cap inherited from a priority group.');
    nodes.push(h('span', { class: ['quota-pill', 'regular'], 'data-tip': tip }, lbl));
  } else if (src === 'policy' && showDefault) {
    nodes.push(h('span', { class: ['quota-pill', 'mixed'] }, t('Default policy')));
  }

  if (cmp && Object.prototype.hasOwnProperty.call(COMPARED_TO_DEFAULT_LABELS, cmp) && (cmp !== 'same' || showDefault)) {
    const cmpTip = {
      raised: t('Higher limit than the default cap policy.'),
      lowered: t('Stricter limit than the default cap policy.'),
      exempt: t('Exempt from automatic cap enforcement.'),
      blocked: t('Blocked by an active user or group rule.'),
      mixed: t('Some limits are higher and some are lower than default.'),
      same: t('Matches the default cap policy.'),
    }[cmp];
    nodes.push(h('span', { class: ['delta-pill', cmp], 'data-tip': cmpTip }, t(COMPARED_TO_DEFAULT_LABELS[cmp])));
  }

  return nodes.length ? h('span', { class: 'policy-source-inline' }, ...nodes) : null;
}

/** Visual precedence chain for User 360 Drawer: User override > Group (#N Name) > Default policy. */
export function policyChain(groupsInfo, iam) {
  const gi = groupsInfo || {};
  const src = gi.effectiveSource || (iam && iam.effectiveSource) || null;
  const gName = gi.matchedGroupName || (iam && iam.matchedGroupName) || null;
  const gPrio = isNum(gi.matchedGroupPriority) ? gi.matchedGroupPriority
    : (iam && isNum(iam.matchedGroupPriority) ? iam.matchedGroupPriority : null);
  const cmp = gi.comparedToDefault || (iam && iam.comparedToDefault) || null;
  if (!src && !cmp) return null;

  const groupLabel = gName
    ? t('Group ({g})', { g: isNum(gPrio) ? `#${gPrio} ${gName}` : gName })
    : t('Priority group');
  const step = (id, label) => h('span', {
    class: ['policy-chain-step', `src-${id}`, src === id ? 'active' : ''],
  }, label);

  return h('div', { class: 'policy-chain' },
    step('user', t('User override')),
    h('span', { class: 'policy-chain-sep', 'aria-hidden': 'true' }, '\u203a'),
    step('group', groupLabel),
    h('span', { class: 'policy-chain-sep', 'aria-hidden': 'true' }, '\u203a'),
    step('policy', t('Default policy')),
    cmp && Object.prototype.hasOwnProperty.call(COMPARED_TO_DEFAULT_LABELS, cmp)
      ? h('span', { class: ['delta-pill', cmp] }, t(COMPARED_TO_DEFAULT_LABELS[cmp]))
      : null);
}

/** Progress bar + percentage cell for one model's share of a user's cost. */
export function costShareCell(share) {
  if (!isNum(share)) return h('span', { class: 'text-muted' }, DASH);
  return h('div', { class: 'share-cell' }, progress(Math.min(1, Math.max(0, share)), 'accent'), h('span', { class: 'tabular' }, fmt.pct(share, 0)));
}

/** Live filtered subtotal strip rendered above User x Model tables. */
function summaryMetering(rows) {
  return meteringColumns(rows).map((c) => {
    const total = rows.reduce((sum, r) => sum + (isNum(c.value(r)) ? c.value(r) : 0), 0);
    return [c.label, c.render({ failedRequests: total, providerMetering: { wtu: total, costUsd: total } })];
  });
}

export function filteredCostSummary(rows, ccy = 'USD', { showUserCount = true } = {}) {
  const list = Array.isArray(rows) ? rows : [];
  const users = new Set(list.map((r) => r.email || r.person).filter(Boolean)).size;
  const models = new Set(list.map((r) => r.model).filter(Boolean)).size;
  const reqs = list.reduce((acc, r) => acc + (isNum(r.requests) ? r.requests : 0), 0);
  let tokSum = 0;
  let hasTok = false;
  let costSum = 0;
  let hasCost = false;
  let incTok = 0;
  let incVal = 0;
  let hasIncVal = false;
  let incBilled = 0;
  let hasIncBilled = false;
  let incWaived = 0;
  let ovTok = 0;
  let ovCost = 0;
  let anyWaived = false;
  let anyBilledReg = false;
  let resolvedCcy = ccy;
  list.forEach((r) => {
    if (isNum(r.tokens)) { tokSum += r.tokens; hasTok = true; }
    if (isNum(r.cost)) {
      costSum += r.cost;
      hasCost = true;
      if (r.currency) resolvedCcy = r.currency;
    }
    const q = extractQuota(r);
    if (q) {
      incTok += q.includedTokens;
      ovTok += q.overageTokens;
      if (q.hasIncluded) {
        if (q.excludeIncludedQuota) anyWaived = true;
        else anyBilledReg = true;
      }
      if (isNum(q.includedListValue)) { incVal += q.includedListValue; hasIncVal = true; }
      if (isNum(q.includedBilledCost)) { incBilled += q.includedBilledCost; hasIncBilled = true; }
      if (isNum(q.includedWaivedCost)) incWaived += q.includedWaivedCost;
      if (isNum(q.overageCost)) ovCost += q.overageCost;
    }
  });
  const isWaivedMode = anyWaived && !anyBilledReg;
  const savedTotal = incWaived > 0 ? incWaived : (hasIncVal ? incVal : 0);
  const item = (label, value, emphasis = false) => h('div', { class: 'model-summary-item' },
    h('span', { class: 'model-summary-label' }, label),
    h('span', { class: ['model-summary-value', emphasis ? 'emphasis' : ''] }, value));
  return h('div', { class: 'model-summary-bar', role: 'status', 'aria-live': 'polite' },
    showUserCount ? item(t('Users'), fmt.int(users)) : null,
    item(t('Models'), fmt.int(models)),
    item(t('Requests'), fmt.int(reqs)),
    ...summaryMetering(rows).map(([label, value]) => item(label, value)),
    hasTok ? item(t('Total tokens'), fmt.compact(tokSum)) : null,
    incTok > 0 && isWaivedMode ? item(
      t('Included quota ({zero})', { zero: fmt.currency(0, resolvedCcy) }),
      savedTotal > 0 ? `${fmt.compact(incTok)} (~${_formatModelMoney(savedTotal, resolvedCcy)})` : fmt.compact(incTok),
    ) : null,
    incTok > 0 && !isWaivedMode ? item(
      t('Regular quota'),
      hasIncBilled ? `${fmt.compact(incTok)} \u00b7 ${_formatModelMoney(incBilled, resolvedCcy)}` : fmt.compact(incTok),
    ) : null,
    incTok > 0 && (ovTok > 0 || ovCost > 0) ? item(
      isWaivedMode ? t('Billable overage') : t('Overage'),
      `${fmt.compact(ovTok)} \u00b7 ${_formatModelMoney(ovCost, resolvedCcy)}`,
      ovCost > 0,
    ) : null,
    item(t('Estimated cost'), hasCost ? _formatModelMoney(costSum, resolvedCcy) : DASH, hasCost && !(isWaivedMode && incTok > 0 && costSum === 0)));
}

/* ------------------------------------------------------------------ user 360 drawer */

const DETAIL_PARTS = ['core', 'activity'];
// Antigravity totals come from the core part: the same usage source as the Antigravity page and the model table.
const AGY_METRICS = new Set(['antigravityRequests', 'antigravityTokens']);
const SURFACE_ORDER = ['gemini_enterprise', 'notebooklm', 'antigravity', 'agent_platform'];

function laterOf(a, b) {
  if (!a) return b || null;
  if (!b) return a;
  return new Date(b).getTime() > new Date(a).getTime() ? b : a;
}

/** Joins the two parts of the user details; either may still be loading or have failed. */
function mergeUserDetail(core, activity) {
  const c = core || {};
  const a = activity || {};
  const cu = c.user || {};
  const au = a.user || {};
  const cm = c.metrics || {};
  const am = a.metrics || {};
  const metrics = {};
  new Set([...Object.keys(cm), ...Object.keys(am)]).forEach((k) => {
    const [first, second] = AGY_METRICS.has(k) ? [cm[k], am[k]] : [am[k], cm[k]];
    metrics[k] = isNum(first) ? first : (isNum(second) ? second : null);
  });
  const surfaces = new Set([...(cu.surfaces || []), ...(au.surfaces || [])]);
  return {
    user: {
      uid: cu.uid || au.uid || null,
      email: cu.email || au.email || null,
      lastActive: laterOf(cu.lastActive, au.lastActive),
      surfaces: [...SURFACE_ORDER.filter((sf) => surfaces.has(sf)), ...[...surfaces].filter((sf) => !SURFACE_ORDER.includes(sf))],
    },
    metrics,
    activity: a.activity || null,
    antigravity: c.antigravity || null,
    models: c.models || null,
    modelTotals: c.modelTotals || null,
    agents: a.agents || null,
    files: a.files || null,
    armorEvents: a.armorEvents || null,
    iam: c.iam || null,
    projectsBreakdown: c.projectsBreakdown || null,
    groupsInfo: c.groupsInfo || null,
  };
}

function mergeWarnings(...metas) {
  const seen = new Set();
  const out = [];
  metas.forEach((meta) => ((meta && meta.warnings) || []).forEach((w) => {
    const key = `${w.source}|${w.code}|${w.message}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(w);
  }));
  return out;
}

const DRAWER_ROLLING_PRESETS = [
  ['7d', 'Last 7 days'],
  ['14d', 'Last 14 days'],
  ['30d', 'Last 30 days'],
  ['90d', 'Last 90 days'],
];

/**
 * Builds grouped dropdown options (`By month` with only accumulated months + optional `Quick ranges`)
 * shared by the User drawer, Model drawer, and Models & Tokens page header.
 */
export function buildPeriodGroups({ initialRange = null, scope = 'all', includeRolling = true, extraLeading = null } = {}) {
  const init = initialRange && initialRange.start && initialRange.end
    ? { start: initialRange.start, end: initialRange.end, key: initialRange.key || null }
    : { start: store.range.start, end: store.range.end, key: store.range.preset || null };
  const curYm = today().slice(0, 7);
  const months = availableMonthsFor(scope);
  let initKey = init.key || null;
  if (initKey === 'days:30') initKey = '30d';
  else if (initKey === 'days:90') initKey = '90d';
  else if (initKey === 'mtd') initKey = `month:${curYm}`;
  else if (initKey === 'prev_month') {
    const prev = computeRange('prev_month');
    if (prev && prev.start) initKey = `month:${prev.start.slice(0, 7)}`;
  }

  const groups = [];
  const leading = [];
  if (extraLeading && extraLeading.value) leading.push(extraLeading);
  if (initKey === 'cap' && !leading.some((o) => o.value === 'cap')) {
    leading.push({
      value: 'cap',
      label: t('Current cap period'),
      shortLabel: `${t('Current cap period')} (${fmt.dateRange(init.start, init.end)})`,
      desc: fmt.dateRange(init.start, init.end),
      tag: t('Active'),
      tagTone: 'accent',
      start: init.start,
      end: init.end,
    });
  }
  if (leading.length) groups.push({ label: null, items: leading });

  const monthItems = [];
  const seenMonths = new Set();
  const pushMonth = (ym, fallbackRange = null) => {
    if (!ym || seenMonths.has(ym)) return;
    const mr = monthRange(ym) || fallbackRange;
    if (!mr) return;
    seenMonths.add(ym);
    const isCur = ym === curYm;
    monthItems.push({
      value: `month:${ym}`,
      label: ym,
      shortLabel: isCur ? `${ym} (${t('Month to date')})` : ym,
      desc: fmt.dateRange(mr.start, mr.end),
      tag: isCur ? t('In progress') : null,
      tagTone: isCur ? 'accent' : null,
      start: mr.start,
      end: mr.end,
    });
  };
  months.forEach((ym) => pushMonth(ym));
  if (initKey && initKey.startsWith('month:')) pushMonth(initKey.slice(6), { start: init.start, end: init.end });
  if (monthItems.length) groups.push({ label: t('By month'), items: monthItems });

  if (includeRolling) {
    const rollingItems = [];
    DRAWER_ROLLING_PRESETS.forEach(([key, label]) => {
      const r = computeRange(key);
      if (r) {
        rollingItems.push({
          value: key,
          label: t(label),
          shortLabel: t(label),
          desc: fmt.dateRange(r.start, r.end),
          start: r.start,
          end: r.end,
        });
      }
    });
    if (rollingItems.length) groups.push({ label: t('Quick ranges'), items: rollingItems });
  }

  const flat = groups.flatMap((g) => g.items);
  let active = (initKey && flat.find((o) => o.value === initKey))
    || flat.find((o) => o.start === init.start && o.end === init.end)
    || null;
  if (!active) {
    active = {
      value: 'custom',
      label: fmt.dateRange(init.start, init.end),
      shortLabel: fmt.dateRange(init.start, init.end),
      desc: t('Custom range'),
      start: init.start,
      end: init.end,
    };
    groups.unshift({ label: null, items: [active] });
    flat.unshift(active);
  }
  return { groups, options: flat, active };
}

/**
 * User details. `email` is the address of the row that was opened: it is shown at once and sent with the uid, so the
 * server does not have to resolve the uid against every user's activity first (it verifies that both match).
 * `range` optionally pins the initial window (for example, the Antigravity settlement period or selected month) instead
 * of the global top-bar range; a branded period selector inside the drawer lets the viewer switch accumulated months or
 * rolling windows. Closing the drawer cancels what is still loading.
 */
export function openUserDrawer(uid, { onChanged, email, range, scope = null } = {}) {
  const known = typeof email === 'string' && email.includes('@') ? email.trim().toLowerCase() : null;
  const monthScope = scope || (range && range.scope) || (range && range.key === 'cap' ? 'antigravity' : 'users');
  const initPreset = range && range.start && range.end
    ? (range.key || range.preset || 'custom')
    : (store.range.preset || '14d');
  const initStart = (range && range.start) || store.range.start;
  const initEnd = (range && range.end) || store.range.end;
  const capPresets = initPreset === 'cap' && initStart && initEnd
    ? [{ key: 'cap', label: t('Current cap period'), start: initStart, end: initEnd }]
    : null;
  let activeRange = { preset: initPreset, start: initStart, end: initEnd };
  const drawer = openDrawer({
    title: known || t('User details'),
    subtitle: t('Loading'),
    width: 820,
    content: (body) => mount(body, skeleton('lines')),
  });
  const lead = drawer.dialog.querySelector('.drawer-heading');
  const titleEl = drawer.dialog.querySelector('.drawer-title');
  const subEl = drawer.dialog.querySelector('.drawer-subtitle');
  let hasAvatar = false;
  const showAvatar = (addr) => {
    if (hasAvatar || !addr || !lead) return;
    lead.prepend(avatar(addr, 'lg'));
    hasAvatar = true;
  };
  showAvatar(known);
  let controller = new AbortController();
  const base = known ? { uid, email: known } : { uid };
  const data = {};
  const metas = {};
  const errors = {};
  let view = null;

  const currentRange = () => ({ start: activeRange.start, end: activeRange.end });
  const selectRange = (next) => {
    if (!next || !next.start || !next.end) return;
    if (next.start === activeRange.start && next.end === activeRange.end && next.preset === activeRange.preset) return;
    activeRange = { preset: next.preset || 'custom', start: next.start, end: next.end };
    controller.abort();
    controller = new AbortController();
    DETAIL_PARTS.forEach((p) => { delete data[p]; delete metas[p]; delete errors[p]; });
    if (view) view.reset();
    if (subEl) subEl.textContent = t('Loading');
    DETAIL_PARTS.forEach(fetchPart);
    update();
  };

  const unsubMonths = on('availableMonths', () => {
    if (view) view.syncRange();
  });
  drawer.dialog.addEventListener('close', () => {
    controller.abort();
    unsubMonths();
  });

  const update = () => {
    if (!drawer.dialog.isConnected) return;
    if (!view) {
      view = userDetailView(drawer, onChanged, fetchPart, {
        scope: monthScope,
        extraPresets: capPresets,
        getState: () => activeRange,
        getRange: currentRange,
        onSelectRange: selectRange,
      });
    }
    const pending = {};
    DETAIL_PARTS.forEach((p) => { pending[p] = !data[p] && !errors[p]; });
    if (DETAIL_PARTS.every((p) => errors[p])) {
      view.renderError(errors.core, () => {
        DETAIL_PARTS.forEach((p) => { delete data[p]; delete metas[p]; delete errors[p]; });
        view.reset();
        DETAIL_PARTS.forEach(fetchPart);
        update();
      });
      if (subEl) subEl.textContent = t('Data source unavailable');
      return;
    }
    const d = mergeUserDetail(data.core, data.activity);
    const u = d.user;
    if (titleEl) titleEl.textContent = u.email || known || t('Unattributed');
    if (subEl) {
      if (u.lastActive) subEl.textContent = t('Last active {time}', { time: fmt.relative(u.lastActive) });
      else subEl.textContent = (pending.core || pending.activity) ? t('Loading') : t('No recent activity');
    }
    if (u.email || known) showAvatar(u.email || known);
    else if (!pending.core && !pending.activity) showAvatar('?');
    view.render(d, { pending, errors, warnings: mergeWarnings(metas.core, metas.activity) });
  };

  function fetchPart(part) {
    delete errors[part];
    delete data[part];
    const reqController = controller;
    const rng = currentRange();
    api.get('/api/v1/users/detail', rangeParams({ ...base, part, start: rng.start, end: rng.end }), { signal: reqController.signal }).then((res) => {
      if (reqController !== controller) return;
      data[part] = res.data || {};
      metas[part] = res.meta;
      update();
    }).catch((err) => {
      if (isAbort(err) || reqController !== controller) return;
      errors[part] = err;
      update();
    });
    if (view) update(); // a retried part shows its placeholders again
  }

  DETAIL_PARTS.forEach(fetchPart);
  update();
  return drawer;
}

/** The drawer body: fixed sections filled as the parts arrive, so what is already shown does not move or redraw. */
function userDetailView(drawer, onChanged, retry, periodCtrl) {
  const section = () => h('div', { class: 'drawer-section' });
  // Core sections first, activity sections last: the slower activity part never pushes down what is already shown.
  const hosts = {
    notice: section(), head: section(), stats: section(), models: section(), access: section(), agy: section(),
    activity: section(), lists: section(),
  };
  mount(drawer.body, Object.values(hosts));
  const shown = {};
  const stateOf = (part, pending, errors) => {
    if (pending[part]) return 'pending';
    return errors[part] ? 'error' : 'ready';
  };
  const failed = (part, err) => card({ body: errorState(err, { compact: true, onRetry: () => retry(part) }) });
  const headBadges = h('div', { class: 'row wrap' });
  const rangeSpan = h('span', { class: 'cell-sub' });
  const periodPicker = dateRangeControl({
    getState: () => periodCtrl.getState(),
    scope: periodCtrl.scope,
    extraPresets: periodCtrl.extraPresets,
    onSelect: (next) => periodCtrl.onSelectRange(next),
    compact: true,
    align: 'end',
  });
  mount(hosts.head, h('div', { class: 'row wrap drawer-head-row' },
    headBadges,
    h('div', { class: 'drawer-range' }, periodPicker, rangeSpan)));

  const syncHeadRange = () => {
    const rng = periodCtrl.getRange();
    periodPicker.sync();
    rangeSpan.textContent = rangeText(rng);
    return rng;
  };

  return {
    syncRange() {
      syncHeadRange();
    },
    reset() {
      shown.core = null;
      shown.activity = null;
    },
    renderError(err, onRetryAll) {
      syncHeadRange();
      mount(headBadges);
      mount(hosts.notice);
      mount(hosts.stats);
      mount(hosts.models, card({ body: errorState(err, { onRetry: onRetryAll }) }));
      mount(hosts.agy);
      mount(hosts.access);
      mount(hosts.activity);
      mount(hosts.lists);
    },
    render(d, { pending, errors, warnings }) {
      const rng = syncHeadRange();
      mount(hosts.notice, warningsNotice(warnings));
      mount(headBadges,
        surfaceChips(d.user && d.user.surfaces),
        identityBadges({ email: d.user && d.user.email, principalType: d.iam && d.iam.serviceAccount ? 'service_account' : null, ...(d.iam || {}) }),
        d.iam ? iamBadge(d.iam, { surfaceContext: 'users' }) : null,
        policySourceBadges(d.groupsInfo || d.iam, { compact: true }));
      mount(hosts.stats, detailStats(d, pending));
      const core = stateOf('core', pending, errors);
      if (shown.core !== core) {
        shown.core = core;
        if (core === 'pending') {
          mount(hosts.models, card({ title: t('Models used'), subtitle: rangeText(rng), body: skeleton('table') }));
          mount(hosts.agy);
          mount(hosts.access, card({ title: t('Antigravity access (IAM)'), body: skeleton('lines') }));
        } else if (core === 'error') {
          mount(hosts.models, failed('core', errors.core));
          mount(hosts.agy);
          mount(hosts.access);
        } else {
          mount(hosts.models, modelsSection(d, rng));
          mount(hosts.agy, agySection(d));
          const accessCards = [
            d.iam ? iamCard(drawer, d, onChanged) : null,
            userGroupsCard(d),
            userProjectsCard(d),
            d.iam && !d.iam.serviceAccount ? workspaceAccessCard(drawer, d, onChanged) : null,
          ].filter(Boolean);
          mount(hosts.access, accessCards.length ? accessCards : null);
        }
      }
      const act = stateOf('activity', pending, errors);
      if (shown.activity !== act) {
        shown.activity = act;
        if (act === 'pending') {
          mount(hosts.activity, card({ title: t('Activity'), subtitle: rangeText(rng), body: skeleton('block', 200) }));
          mount(hosts.lists);
        } else if (act === 'error') {
          mount(hosts.activity, failed('activity', errors.activity));
          mount(hosts.lists);
        } else {
          mount(hosts.activity, activitySection(d, rng));
          mount(hosts.lists, listSections(d));
        }
      }
    },
  };
}

function modelRowsOf(d) {
  if (Array.isArray(d.models) && d.models.length) return d.models;
  const ag = d.antigravity || {};
  return (ag.byModel || []).map((row) => ({
    ...row,
    surface: row.surface || 'antigravity',
    outputTokens: isNum(row.outputTokens) ? row.outputTokens : (isNum(row.tokens) && isNum(row.promptTokens) ? Math.max(row.tokens - row.promptTokens, row.candidateTokens || 0, 0) : row.candidateTokens),
  }));
}

function costOf(d, modelRows) {
  const mt = d.modelTotals || {};
  const fallback = modelRows.reduce((acc, r) => acc + (isNum(r.cost) ? r.cost : 0), 0);
  const hasAnyCost = isNum(mt.cost) || modelRows.some((r) => isNum(r.cost));
  const total = isNum(mt.cost) ? mt.cost : (hasAnyCost ? fallback : null);
  const ccy = mt.currency || (modelRows.find((r) => r.currency) || {}).currency || (d.iam && d.iam.currency) || 'USD';
  return { total, ccy };
}

function agyRequestsText(m, totals) {
  const text = t('{n} requests', { n: fmt.int(m.antigravityRequests) });
  return totals && totals.failedRequests > 0 ? `${text} \u00b7 ${t('{n} failed', { n: fmt.int(totals.failedRequests) })}` : text;
}

/** Headline numbers; a value whose part is still loading shows a placeholder bar. */
function detailStats(d, pending) {
  const m = d.metrics || {};
  const rows = modelRowsOf(d);
  const { total, ccy } = costOf(d, rows);
  const qb = extractQuota(d.modelTotals || (d.iam && d.iam.quotaBreakdown) || null);
  let costSub = !pending.core && rows.length ? t('{n} models', { n: fmt.int(rows.length) }) : null;
  if (!pending.core && qb && qb.hasSplit) {
    if (qb.isWaivedOnly) {
      const saved = isNum(qb.includedWaivedCost) && qb.includedWaivedCost > 0 ? qb.includedWaivedCost : qb.includedListValue;
      costSub = isNum(saved) && saved > 0
        ? t('Regular {tok} ({zero} · ~{v} saved)', { tok: fmt.compact(qb.includedTokens), zero: fmt.currency(0, ccy), v: _formatModelMoney(saved, ccy) })
        : t('Included quota ({zero}) \u00b7 {tok} tokens', { zero: fmt.currency(0, ccy), tok: fmt.compact(qb.includedTokens) });
    } else if (qb.excludeIncludedQuota) {
      costSub = t('Regular {reg} ({zero}) \u00b7 Overage {ov} ({v})', {
        reg: fmt.compact(qb.includedTokens),
        zero: fmt.currency(0, ccy),
        ov: fmt.compact(qb.overageTokens),
        v: _formatModelMoney(qb.overageCost || 0, ccy),
      });
    } else if (qb.hasOverage) {
      costSub = isNum(qb.includedBilledCost) && isNum(qb.overageCost)
        ? t('Regular {reg} ({rv}) \u00b7 Overage {ov} ({ovv})', {
          reg: fmt.compact(qb.includedTokens),
          rv: _formatModelMoney(qb.includedBilledCost, ccy),
          ov: fmt.compact(qb.overageTokens),
          ovv: _formatModelMoney(qb.overageCost, ccy),
        })
        : t('Regular {reg} \u00b7 Overage {ov}', { reg: fmt.compact(qb.includedTokens), ov: fmt.compact(qb.overageTokens) });
    } else {
      costSub = t('Regular quota (billed) \u00b7 {tok} tokens', { tok: fmt.compact(qb.includedTokens) });
    }
  }
  const show = (loading, text) => (loading ? h('span', { class: ['skeleton', 'skeleton-line', 'stat-skeleton'] }) : text);
  if (isAccountEmail(d.user && d.user.email)) {   // prompts, agents and licenses belong to people
    return h('div', { class: 'stat-row' },
      stat(t('Estimated cost'), show(pending.core, isNum(total) ? _formatModelMoney(total, ccy) : DASH), costSub),
      stat(t('Gemini Platform calls'), show(pending.core, fmt.int(m.agentPlatformCalls))),
      stat(t('Antigravity tokens'), show(pending.core, fmt.compact(m.antigravityTokens)), pending.core ? null : agyRequestsText(m, d.modelTotals)));
  }
  return h('div', { class: 'stat-row' },
    stat(t('Estimated cost'), show(pending.core, isNum(total) ? _formatModelMoney(total, ccy) : DASH), costSub),
    stat(t('Antigravity tokens'), show(pending.core, fmt.compact(m.antigravityTokens)), pending.core ? null : agyRequestsText(m, d.modelTotals)),
    stat(t('Gemini Enterprise prompts'), show(pending.activity, fmt.int(m.gePrompts))),
    stat(t('Agent calls'), show(pending.activity, fmt.int(m.agentCalls))),
    stat(t('Gemini Notebook prompts'), show(pending.activity, fmt.int(m.notebooklmPrompts))),
    stat(t('Model Armor blocks'), show(pending.activity, fmt.int(m.armorBlocks))));
}

function modelsSection(d, range = null) {
  const modelRows = modelRowsOf(d);
  if (!modelRows.length) return null;
  const { ccy: costCcy } = costOf(d, modelRows);
  const surfaceLabels = { antigravity: 'Antigravity', agent_platform: 'Gemini Platform' };
  const surfaces = Array.from(new Set(modelRows.map((row) => row.surface).filter(Boolean)));
  let activeSurface = 'all';
  const host = h('div');
  const chipBar = h('div', { class: 'chips' });
  const drawModels = () => {
    const filtered = activeSurface === 'all' ? modelRows : modelRows.filter((row) => row.surface === activeSurface);
    if (surfaces.length > 1) {
      mount(chipBar, [['all', t('All surfaces')], ...surfaces.map((sf) => [sf, t(surfaceLabels[sf] || sf)])].map(([val, lbl]) => chip(lbl, {
        pressed: activeSurface === val,
        onClick: () => { activeSurface = val; drawModels(); },
      })));
    }
    mount(host,
      filteredCostSummary(filtered, costCcy, { showUserCount: false }),
      dataTable({
        columns: [
          {
            key: 'model',
            label: t('Model'),
            render: (r) => h('div', { class: 'row wrap' },
              h('span', { class: 'cell-mono' }, r.model || DASH),
              r.credit === false ? badge(t('Paid model'), 'warning', { size: 'sm' }) : null),
            value: (r) => r.model || '',
            csv: (r) => r.model || '',
          },
          {
            key: 'surface',
            label: t('Surface'),
            render: (r) => badge(t(surfaceLabels[r.surface] || r.surface || ''), r.surface === 'antigravity' ? 'accent' : 'info', { size: 'sm' }),
            value: (r) => r.surface || '',
          },
          { key: 'requests', label: t('Requests'), align: 'num', format: fmt.int },
          { key: 'promptTokens', label: t('Input tokens'), align: 'num', format: fmt.compact, csv: (r) => (isNum(r.promptTokens) ? r.promptTokens : '') },
          { key: 'cachedTokens', label: t('From cache'), align: 'num', format: fmt.compact, csv: (r) => (isNum(r.cachedTokens) ? r.cachedTokens : '') },
          { key: 'outputTokens', label: t('Output tokens'), align: 'num', format: fmt.compact, csv: (r) => (isNum(r.outputTokens) ? r.outputTokens : '') },
          { key: 'tokens', label: t('Total tokens'), align: 'num', render: (r) => (isNum(r.tokens) ? h('span', { class: 'fw-600' }, fmt.compact(r.tokens)) : h('span', { class: 'text-muted' }, DASH)), value: (r) => r.tokens, csv: (r) => (isNum(r.tokens) ? r.tokens : '') },
          {
            key: 'cost',
            label: t('Estimated cost'),
            align: 'num',
            render: (r) => quotaCostCell(r, r.currency || costCcy, { showSub: true, costField: 'cost' }),
            value: (r) => r.cost,
            csv: (r) => (isNum(r.cost) ? r.cost : ''),
          },
          ...meteringColumns(modelRows),
          {
            key: 'costShare',
            label: t('Cost share'),
            align: 'num',
            render: (r) => costShareCell(r.costShare),
            value: (r) => r.costShare,
            csv: (r) => (isNum(r.costShare) ? r.costShare : ''),
          },
        ],
        rows: filtered,
        searchable: modelRows.length > 6,
        pageSize: 10,
        initialSort: { key: 'cost', dir: 'desc' },
        toolbar: surfaces.length > 1 ? chipBar : null,
        exportName: `user-models-${(d.user && d.user.uid) || 'user'}`,
      }));
  };
  drawModels();
  return card({
    title: t('Models used'),
    subtitle: `${t('Per-model requests, tokens and estimated cost for this user')} \u00b7 ${rangeText(range)}`,
    flush: true,
    body: host,
  });
}

function activitySection(d, range = null) {
  const actHost = h('div');
  const WORKSPACE_KEYS = ['gePrompts', 'agentCalls', 'notebooklmPrompts'];
  const ACT_COLORS = { gePrompts: colorAt(0), agentCalls: colorAt(1), notebooklmPrompts: colorAt(2), antigravityRequests: colorAt(3) };
  const agSeries = ((d.activity && d.activity.series) || []).find((sr) => sr.key === 'antigravityRequests');
  const hasAg = Boolean(agSeries && (agSeries.values || []).some((v) => isNum(v) && v > 0));
  const actOpts = (view) => ({
    ...fromTimeline(d.activity, {
      include: view === 'antigravity' ? ['antigravityRequests'] : WORKSPACE_KEYS, colors: ACT_COLORS,
      names: { gePrompts: t('Gemini Enterprise prompts'), agentCalls: t('Agent calls'), notebooklmPrompts: t('Gemini Notebook prompts'), antigravityRequests: t('Antigravity requests') },
    }),
    height: 200, integer: true,
  });
  let actChart = null;
  const actToggle = hasAg ? segmented(
    [{ value: 'workspace', label: t('Workspace') }, { value: 'antigravity', label: 'Antigravity' }],
    'workspace', (v) => { if (actChart) actChart.update(actOpts(v)); }, { label: t('Activity') }) : null;
  const c = card({ title: t('Activity'), subtitle: rangeText(range), actions: actToggle, body: actHost });
  requestAnimationFrame(() => { if (!actHost.isConnected) return; actChart = lineChart(actHost, actOpts('workspace')); });
  return c;
}

function agySection(d) {
  const ag = d.antigravity || {};
  if (!((ag.byModel && ag.byModel.length) || (ag.byClient && ag.byClient.length))) return null;
  const modelHost = h('div');
  const grid = h('div', { class: 'grid' },
    (() => { const c = card({ title: t('Antigravity tokens by model'), body: modelHost }); c.classList.add('span-6'); return c; })(),
    (() => {
      const c = card({ title: t('Antigravity clients'), body: dataTable({
        columns: [
          { key: 'client', label: t('Client'), render: (r) => h('span', { title: r.client || '' }, clientLabel(r.client) || DASH), value: (r) => clientLabel(r.client) },
          { key: 'requests', label: t('Requests'), align: 'num', format: fmt.int },
          { key: 'tokens', label: t('Tokens'), align: 'num', format: fmt.compact },
        ],
        rows: ag.byClient || [], searchable: false, pageSize: 6,
      }), flush: true });
      c.classList.add('span-6');
      return c;
    })());
  requestAnimationFrame(() => {
    if (!modelHost.isConnected) return;
    donutChart(modelHost, {
      items: (ag.byModel || []).map((x, i) => ({ label: x.model, value: x.tokens, color: colorAt(i) })),
      format: fmt.compact, centerValue: fmt.compact((ag.byModel || []).reduce((a, b) => a + (b.tokens || 0), 0)), centerLabel: t('tokens'), size: 140,
    });
  });
  return grid;
}

function listSections(d) {
  const out = [];
  if (d.agents && d.agents.length) {
    out.push(card({ title: t('Agents used'), flush: true, body: dataTable({
      columns: [
        { key: 'agent', label: t('Agent'), render: (r) => h('span', { class: 'cell-main' }, r.agent) },
        { key: 'calls', label: t('Calls'), align: 'num', format: fmt.int },
        { key: 'lastUsed', label: t('Last used'), render: (r) => fmt.dateTime(r.lastUsed), value: (r) => r.lastUsed },
      ],
      rows: d.agents, searchable: false, pageSize: 6, initialSort: { key: 'calls', dir: 'desc' },
    }) }));
  }
  if (d.files && d.files.length) {
    out.push(card({ title: t('Uploaded files'), flush: true, body: dataTable({
      columns: [
        { key: 'time', label: t('Time'), render: (r) => fmt.dateTime(r.time), value: (r) => r.time },
        { key: 'fileName', label: t('File'), render: (r) => (r.restricted ? h('span', { class: 'muted' }, t('Restricted')) : (r.fileName ? h('span', { class: 'truncate cell-main', title: r.fileName }, r.fileName) : (r.fileId ? h('span', { class: 'cell-mono text-muted', title: r.fileId }, `file_${r.fileId}`) : h('span', { class: 'text-muted' }, t('Name not recorded'))))) },
        { key: 'mimeType', label: t('Type'), render: (r) => h('span', { class: 'cell-mono truncate', title: r.mimeType || '' }, r.mimeType || DASH) },
      ],
      rows: d.files, searchable: false, pageSize: 6,
    }) }));
  }
  if (d.armorEvents && d.armorEvents.length) {
    out.push(card({ title: t('Model Armor events'), flush: true, body: dataTable({
      columns: [
        { key: 'time', label: t('Time'), render: (r) => fmt.dateTime(r.time), value: (r) => r.time },
        { key: 'verdict', label: t('Verdict'), render: (r) => statusBadge(r.verdict, { size: 'sm' }) },
        { key: 'filters', label: t('Filters'), render: (r) => h('div', { class: 'chips' }, (r.filters || []).map((f) => h('span', { class: 'chip' }, filterName(f)))) },
        { key: 'text', label: t('Content'), render: (r) => { if (r.restricted) return h('span', { class: 'muted' }, t('Restricted')); const text = readableContent(r.text); return h('span', { class: 'truncate', title: text }, text || DASH); } },
      ],
      rows: d.armorEvents, searchable: false, pageSize: 6,
    }) }));
  }
  return out;
}

const CAP_REASON_LABELS = {
  tokens: 'Tokens', requests: 'Requests', cost: 'Estimated cost',
  budget: 'Paid budget spent', credit: 'Weekly free credit used up', paid: 'Paid usage this week',
};

function usdText(v) {
  return fmt.currency(v, 'USD', { precise: true });
}

/** Credit caps: a paid budget, null = no limit, 0 = credits only. */
function budgetLabel(b) {
  if (!isNum(b)) return t('No limit');
  return b === 0 ? t('Credits only') : usdText(b);
}

/** A rule in words, with its explicit end when it has one ("Allowed until Mon, Nov 23, 00:00"). */
export function capRuleText(rule) {
  if (!rule) return null;
  if (rule.type === 'block') return t('Always block');
  if (rule.type === 'limit') return rule.until ? t('Individual cap until {time}', { time: fmt.dateTimeDay(rule.until) }) : t('Individual cap');
  return rule.until ? t('Allowed until {time}', { time: fmt.dateTimeDay(rule.until) }) : t('Always allow');
}

const RULE_TAG_STYLE = { allow: ['success', 'shield-check'], block: ['danger', 'lock'], limit: ['accent', 'gauge'] };

/**
 * One exception rule as a single pill: icon and the rule with its exact end, and when `onRevoke` is given a "Revoke"
 * action inside the same pill (after a divider), so the rule and the way to end it read as one control.
 */
export function ruleTag(rule, { onRevoke, email } = {}) {
  if (!rule) return null;
  const [tone, iconName] = RULE_TAG_STYLE[rule.type] || RULE_TAG_STYLE.allow;
  return h('span', { class: ['rule-tag', `rule-tag-${tone}`] },
    h('span', { class: 'rule-tag-label', title: rule.until ? fmt.relative(rule.until) : null },
      icon(iconName, { size: 13 }),
      h('span', { class: 'rule-tag-text' }, capRuleText(rule))),
    onRevoke ? h('button', {
      type: 'button',
      class: 'rule-tag-action',
      'aria-label': email ? t('Revoke the rule of {email}', { email }) : t('Revoke rule'),
      onclick: onRevoke,
    }, t('Revoke')) : null);
}

/**
 * The current cap period with explicit dates: start to the next reset, or the start of a rolling window.
 * `p` holds start / nextReset (drawer capPeriod) or windowStart / nextReset (Antigravity policy).
 */
export function capPeriodText(p) {
  const start = p && (p.start || p.windowStart);
  if (!start) return null;
  const tz = p && (p.resetTimezone || p.timezone);
  const suffix = tz && tz !== getTimezone() ? ` (${tz})` : '';
  if (p.nextReset) return `${fmt.dateTimeDay(start, tz)} \u2013 ${fmt.dateTimeDay(p.nextReset, tz)}${suffix}`;
  return `${t('Rolling window since {time}', { time: fmt.dateTimeDay(start, tz) })}${suffix}`;
}

/* Audit log action ids (control plane and Caps API) shown as labels; unknown ids are shown as they are. */
const ACTION_LABELS = {
  project_cap_save: 'Project hard cap saved',
  project_cap_delete: 'Project hard cap deleted',
  project_cap_lift: 'Project block lifted',
  default_model_rule_save: 'Default model rule saved',
  default_model_rule_delete: 'Default model rule removed',
  group_model_rule_save: 'Group model rule saved',
  group_model_rule_delete: 'Group model rule removed',
  model_rules_evaluate: 'Model rules evaluated',
  'antigravity.caps_onboarding.apply': 'Caps API IAM roles applied',
  'antigravity.vertex_logging.enable': 'Vertex logging enabled',
  'workspace.projects_excluded': 'Workspace projects excluded',
  'workspace.projects_restored': 'Workspace projects restored',
  notify: 'Notification sent',
  cap_request_approve: 'Cap increase approved',
  cap_request_reject: 'Cap increase rejected',
  cap_request_cancel: 'Cap increase request cancelled',
  enforce_run: 'Enforcement run',
  exception_save: 'Exception rule saved',
  exception_delete: 'Exception rule removed',
  group_create: 'Group created',
  group_update: 'Group updated',
  group_delete: 'Group deleted',
  group_members: 'Group members updated',
  group_sync: 'Google Group synced',
  group_cap_save: 'Group cap rule saved',
  group_cap_delete: 'Group cap rule removed',
  group_block: 'Group blocked',
  group_unblock: 'Group unblocked',
  bulk_user_action: 'Bulk user action',
  allow: 'Access allowed',
  disallow: 'Access disallowed',
  block_all: 'All AI access blocked',
  unblock_all: 'All AI access restored',
  review_suspend: 'Review: suspended',
  review_allow: 'Review: allowed',
  spend_caps_apply: 'Project hard caps applied',
  spend_cap_lift: 'Project hard cap lifted',
  caps_project_caps_sync: 'Project caps synced to the Caps API',
  caps_policy_sync: 'Cap policy synced to the Caps API',
  budgets_save: 'Budgets saved',
  budget_alert: 'Budget alert',
  chargeback_close: 'Chargeback month closed',
  org_import: 'Organization imported',
  ge_features_update: 'Gemini Enterprise features updated',
  agent_playground_query: 'Agent playground query',
  marker_release: 'Leftover marker roles released',
  'caps.enforce': 'Caps API enforcement run',
  'caps.enforce.job_triggered': 'Caps API enforcement job started',
  'caps.enforce.principal_not_found': 'Caps API enforcement: account not found in IAM',
  'caps.policy.updated': 'Caps API policy updated',
  'caps.user.updated': 'Caps API user rule updated',
  'caps.user.deleted': 'Caps API user rule removed',
  'caps.project.updated': 'Caps API project cap updated',
  'caps.project.deleted': 'Caps API project cap removed',
  'caps.project.lifted': 'Caps API project cap lifted',
  'caps.group.updated': 'Caps API group cap updated',
  'caps.group.deleted': 'Caps API group cap removed',
  'group.created': 'Caps API group created',
  'group.updated': 'Caps API group updated',
  'group.deleted': 'Caps API group deleted',
  'group.blocked': 'Caps API group blocked',
  'group.unblocked': 'Caps API group unblocked',
  'group.membership_changed': 'Caps API group members changed',
  'user.blocked': 'User blocked',
  'user.unblocked': 'User unblocked',
  'api_key.created': 'API key created',
  'api_key.revoked': 'API key revoked',
};

/** Human-readable label for a user's effective cap rule or per-project limit source. */
export function ruleSourceLabel(ruleSource, groups = []) {
  const rs = String(ruleSource || '').trim();
  if (rs === 'user') return t('Individual');
  if (rs === 'group_project_cap') return t('Group project cap');
  if (rs === 'user_project_cap') return t('User project cap');
  if (rs === 'project_default') return t('Project default');
  if (rs === 'per_project_scope') return t('Per-project scope');
  if (rs.startsWith('group:')) {
    // "group:a", or "group:a+group:b" when the strictest caps of several groups apply together.
    const names = rs.split('+').filter((part) => part.startsWith('group:')).map((part) => {
      const gid = part.slice(6);
      const match = (groups || []).find((g) => (typeof g === 'string' ? g === gid : g && g.id === gid));
      const name = match && typeof match === 'object' ? (match.name || gid) : gid;
      return `${name}${match && typeof match === 'object' && isNum(match.priority) ? ` (#${match.priority})` : ''}`;
    });
    return names.length > 1 ? t('Groups: {names}', { names: names.join(', ') }) : t('Group: {name}', { name: names[0] });
  }
  return t('Default');
}

/** Audit log action cell: a translated label with the raw id as the tooltip, or the raw id when unknown. */
export function actionCell(action) {
  const raw = action == null ? '' : String(action);
  const label = Object.prototype.hasOwnProperty.call(ACTION_LABELS, raw) ? ACTION_LABELS[raw] : null;
  if (!label) {
    if (!raw) return h('span', null, DASH);
    const human = raw.replace(/^[a-z]+\./, '').replace(/[._]+/g, ' ').trim();
    return h('span', { title: raw }, human ? human.charAt(0).toUpperCase() + human.slice(1) : raw);
  }
  return h('span', { title: raw }, t(label));
}

/** What removing a rule does, in the confirmation and in the toast. */
function ruleRemovalPlan({ email, rule, user, period }) {
  if (rule.type === 'block') {
    return {
      title: t('Remove block rule'),
      message: t('The rule is removed and Antigravity access is restored for {email}. The default cap policy applies again.', { email }),
      confirmLabel: t('Remove'), tone: 'primary', doneTitle: t('Exception rule removed'), after: null,
    };
  }
  const autoMode = ((period || {}).mode || (period || {}).enforcementMode) === 'auto';
  const runNote = autoMode ? ` ${t('Automatic mode: removing the rule starts an enforcement run right away.')}` : '';
  if (rule.type === 'limit') {
    return {
      title: t('Remove individual cap'),
      message: `${t('The individual cap of {email} is removed and the default cap applies again.', { email })}${runNote}`,
      confirmLabel: t('Remove'), tone: 'danger', doneTitle: t('Exception rule removed'), after: null,
    };
  }
  const p = period || {};
  const tz = p.resetTimezone || p.timezone;
  const auto = (p.mode || p.enforcementMode) === 'auto';
  const usage = user && isNum(user.capUsage) ? fmt.pct(user.capUsage, 0) : null;
  let after;
  if (user && user.overCap === true) {
    if (!auto) {
      after = t('{email} is over the cap now ({usage}). After you revoke, {email} moves to the review queue, where you choose Suspend or Allow.', { email, usage: usage || DASH });
    } else if (p.nextReset) {
      after = t('{email} is over the cap now ({usage}). Enforcement runs right away to suspend {email} until {time}.', { email, usage: usage || DASH, time: fmt.dateTimeDay(p.nextReset, tz) });
    } else {
      after = t('{email} is over the cap now ({usage}). Enforcement runs right away to suspend {email} until usage falls below the cap.', { email, usage: usage || DASH });
    }
  } else {
    const later = auto
      ? t('If {email} reaches the cap, Antigravity is suspended automatically.', { email })
      : t('If {email} reaches the cap, {email} moves to the review queue.', { email });
    after = usage ? `${t('Nothing changes now: usage is {usage} of the cap.', { usage })} ${later}` : `${t('Nothing changes now.')} ${later}`;
    after += runNote;
  }
  return {
    title: rule.until ? t('Revoke the allow rule until {time}', { time: fmt.dateTimeDay(rule.until, tz) }) : t('Revoke the always-allow rule'),
    message: `${t('The allow rule of {email} is removed and the default cap applies again.', { email })} ${after}`,
    confirmLabel: t('Revoke'), tone: 'danger', doneTitle: t('Allow rule revoked'), after,
  };
}

/**
 * Confirms and removes one person's exception rule. An allow rule only stops protecting the person (in automatic mode
 * enforcement runs right away; in manual mode they wait for review), a block rule restores access now, and an
 * individual cap falls back to the default cap. `user` carries overCap / capUsage, `period` the cap period (nextReset
 * and the enforcement mode). Returns true when the rule was removed.
 */
export async function removeExceptionRule({ email, rule, user, period }) {
  if (!email || !rule) return false;
  if (!requireAdmin(t('Remove rule'), 'resourcemanager.projects.setIamPolicy')) return false;
  const plan = ruleRemovalPlan({ email, rule, user, period });
  const ok = await confirmDialog({ title: plan.title, message: plan.message, confirmLabel: plan.confirmLabel, tone: plan.tone });
  if (!ok) return false;
  try {
    const res = await postConfirmed('/api/v1/governance/antigravity/exceptions/delete', { email });
    if (!res) return false;
    const ch = res.data && res.data.change;
    const run = res.data && res.data.run;
    let text = plan.after;
    if (ch) {
      text = `${email}: ${t(IAM_STATE_LABELS[ch.previousState] || ch.previousState)} \u2192 ${t(IAM_STATE_LABELS[ch.newState] || ch.newState)}`;
    } else if (run && run.started && run.via === 'job') {
      text = t('Enforcement job started to apply the change. The status updates in about a minute.');
    } else if (run && run.started && run.via === 'run' && (run.suspended || run.restored)) {
      text = t('Applied immediately: {s} suspended \u00b7 {r} restored.', { s: fmt.int(run.suspended), r: fmt.int(run.restored) });
    }
    toast({
      title: plan.doneTitle,
      text,
      tone: 'success',
      timeout: text ? 9000 : 4800,
    });
    return true;
  } catch (err) {
    toast(writeErrorToast(err, t('Action refused')));
    return false;
  }
}

function workspaceAccessCard(drawer, d, onChanged) {
  const iam = d.iam;
  const aiBlock = iam.aiBlocked;
  const actions = [];
  if (iam.actions) {
    if (iam.actions.unblockAll) {
      actions.push(button({
        label: t('Restore AI access'),
        icon: 'unlock',
        size: 'sm',
        variant: 'primary',
        onClick: () => allAiAccessAction(drawer, d, 'unblock_all', onChanged),
      }));
    }
    if (iam.actions.blockAll) {
      actions.push(button({
        label: t('Block all AI access'),
        icon: 'lock',
        size: 'sm',
        variant: 'danger',
        onClick: () => allAiAccessAction(drawer, d, 'block_all', onChanged),
      }));
    }
  }
  const hasRoles = Boolean(iam.bindings && iam.bindings.length);
  let statusNode;
  if (aiBlock && aiBlock.active) {
    statusNode = statusBadge('ALL_AI_BLOCKED', { size: 'sm' });
  } else if (aiBlock && (aiBlock.remainingRoles || []).length) {
    statusNode = badge(t('Dashboard blocked (IAM roles remain)'), 'warning', { dot: true, size: 'sm' });
  } else if (hasRoles) {
    statusNode = badge(t('{n} direct IAM roles', { n: fmt.int(iam.bindings.length) }), 'info', { size: 'sm' });
  } else {
    statusNode = badge(t('No direct IAM roles'), 'neutral', { size: 'sm' });
  }
  const removedList = aiBlock && (aiBlock.removedRoles || []).length ? aiBlock.removedRoles.join(', ') : null;
  const restoreList = aiBlock && (aiBlock.restoreRoles || []).length ? aiBlock.restoreRoles.join(', ') : null;
  return card({
    title: t('AI service & workspace access'),
    subtitle: t('Controls Gemini Enterprise, Gemini Notebook, Antigravity and Gemini Platform IAM roles on this project, plus sign-in to this dashboard.'),
    actions: actions.length ? h('div', { class: 'row' }, actions) : null,
    body: h('div', { class: 'stack' },
      kv([
        [t('Overall status'), statusNode],
        aiBlock && aiBlock.at ? [t('Blocked at'), `${fmt.dateTime(aiBlock.at)}${aiBlock.by ? ` \u00b7 ${aiBlock.by}` : ''}`] : null,
        removedList ? [t('Removed IAM roles'), h('span', { class: 'cell-mono' }, removedList)] : null,
        aiBlock && restoreList ? [t('Roles on restore'), h('span', { class: 'cell-mono' }, restoreList)] : null,
      ]),
      aiBlock && (aiBlock.remainingRoles || []).length ? banner({
        tone: 'warning',
        title: t('Direct AI IAM roles still present'),
        text: t('The following AI roles still exist on this user in Google Cloud IAM: {roles}. Select Block all AI access to remove them.', { roles: aiBlock.remainingRoles.join(', ') }),
      }) : null,
      (iam.bindings && iam.bindings.length) ? dataTable({
        columns: [
          { key: 'role', label: t('Role'), render: (r) => h('span', { class: 'cell-mono' }, r.role) },
          { key: 'member', label: t('Member'), render: (r) => h('span', { class: 'cell-mono' }, r.member) },
          { key: 'conditional', label: t('Conditional'), render: (r) => (r.conditional ? badge(t('Yes'), 'warning', { size: 'sm' }) : h('span', { class: 'muted' }, t('No'))) },
        ],
        rows: iam.bindings, searchable: false, pageSize: 8,
      }) : h('p', { class: 'muted' }, t('No direct project bindings for this user.'))),
  });
}

/** The IAM card of a service account: its cap and the Caps block. No license and no dashboard sign-in. */
function accountActions(drawer, d, onChanged) {
  const iam = d.iam;
  const row = { email: d.user.email, ...iam };
  const projects = [...new Set([...(iam.assignedProjects || []), ...((d.projectsBreakdown && d.projectsBreakdown.projects) || []).map((p) => p.project)])].filter(Boolean);
  const done = () => { drawer.close(); if (onChanged) onChanged(); };
  const can = iam.actions || {};
  const metered = Array.isArray(iam.meteredServices) && iam.meteredServices.length
    ? iam.meteredServices
    : (Array.isArray(iam.services) ? iam.services : []);
  return [
    can.setCap ? button({ label: iam.exception && iam.exception.type === 'limit' ? t('Edit cap') : t('Set a cap'), icon: 'gauge', size: 'sm', variant: 'primary', onClick: () => editAccountCap(row, { currency: iam.currency || 'USD', projects, metered, onSaved: done }) }) : null,
    can.allow ? button({ label: t('Restore now'), icon: 'unlock', size: 'sm', onClick: () => userAction(drawer, d, 'allow', onChanged) }) : null,
    can.unblockServices ? button({ label: t('Unblock'), icon: 'unlock', size: 'sm', onClick: () => unblockAccount(row, { onDone: done }) }) : null,
    can.blockServices ? button({ label: t('Block'), icon: 'lock', size: 'sm', variant: 'danger', onClick: () => blockAccount(row, { projects, onDone: done }) }) : null,
  ].filter(Boolean);
}

/** Why a service account cannot be managed here, or how its cap works. */
function accountNote(iam) {
  if (iam.protected) return banner({ tone: 'info', iconName: 'lock', title: t('Protected service account'), text: `${protectedReason(iam.protectedReason)} ${t('It cannot be capped or blocked. Its usage is still counted and shown.')}` });
  if (iam.confirmationPending) {
    const held = iam.heldProjects || [];
    return banner({
      tone: 'warning', title: t('This older rule blocks nothing more than it does now'),
      text: `${held.length ? `${t('It still blocks in: {list}.', { list: held.join(', ') })} ` : ''}${t('To choose what it does from now on, set the cap again and save it.')}`,
    });
  }
  if (iam.note) return banner({ tone: 'info', title: t('Service account (read-only)'), text: serverText(iam.note) });
  return h('p', { class: 'cell-sub' }, t('Calls that carry a user label in the request header count toward that person, not toward this account.'));
}

function iamCard(drawer, d, onChanged) {
  const iam = d.iam;
  const services = Array.isArray(iam.services) && iam.services.length ? iam.services : ['antigravity'];
  const wide = iam.serviceAccount || services.length > 1 || services[0] !== 'antigravity';
  const rule = iam.exception;
  const projList = Array.isArray(iam.projects) && iam.projects.length
    ? iam.projects.map((p) => (typeof p === 'string' ? p : p && p.project)).filter(Boolean)
    : (Array.isArray(iam.assignedProjects) ? iam.assignedProjects : []);
  const actions = iam.serviceAccount ? accountActions(drawer, d, onChanged) : [];
  if (iam.actions && !iam.serviceAccount) {
    if (iam.actions.setCap) {
      actions.push(button({
        label: rule && rule.type === 'limit' ? t('Edit cap') : t('Set a cap'),
        icon: 'gauge',
        size: 'sm',
        variant: 'primary',
        onClick: () => editPersonCapModal(
          { email: d.user.email, ...iam },
          { currency: iam.currency || 'USD', projects: projList, metered: iam.meteredServices || services, onSaved: () => { drawer.close(); if (onChanged) onChanged(); } },
        ),
      }));
    }
    if (iam.actions.allow) actions.push(button({ label: iam.state === 'CAPPED_BY_TOOL' ? t('Restore now') : (wide ? t('Allow access') : t('Allow Antigravity')), icon: 'unlock', size: 'sm', onClick: () => userAction(drawer, d, 'allow', onChanged) }));
    if (iam.actions.disallow) actions.push(button({ label: wide ? t('Block access') : t('Disallow Antigravity'), icon: 'lock', size: 'sm', variant: 'danger', onClick: () => userAction(drawer, d, 'disallow', onChanged) }));
  }
  const remediation = iam.reason && REMEDIATION[iam.reason] ? t(REMEDIATION[iam.reason]) : (iam.remediation ? serverText(iam.remediation) : null);
  const ccy = iam.currency || 'USD';
  const reasons = (iam.overCapReasons || []).map((r) => t(CAP_REASON_LABELS[r] || r)).join(', ');
  const period = capPeriodText(iam.capPeriod);
  const groupsList = Array.isArray(iam.groups) ? iam.groups : [];
  const ruleCell = rule ? h('div', { class: 'status-cell-row' },
    ruleTag(rule, {
      email: d.user.email,
      onRevoke: async () => {
        const removed = await removeExceptionRule({
          email: d.user.email, rule, user: { overCap: iam.overCap, capUsage: iam.capUsage }, period: iam.capPeriod,
        });
        if (!removed) return;
        drawer.close();
        if (onChanged) onChanged();
      },
    }),
    rule.until ? h('span', { class: 'cell-sub' }, fmt.relative(rule.until)) : null) : null;
  const qb = extractQuota(iam);
  const scopeLabel = iam.capScope === 'per_project'
    ? t('Per project separately')
    : t('Total across all managed projects');
  const groupChips = groupsList.length ? h('div', { class: 'chips' }, groupsList.map((g) => {
    const label = typeof g === 'string'
      ? g
      : `${g.name || g.id}${isNum(g.priority) ? ` (#${g.priority})` : ''}`;
    const tone = typeof g === 'object' && g.blocked ? 'danger' : (typeof g === 'object' && g.hasRule ? 'accent' : 'neutral');
    return badge(label, tone, { size: 'sm' });
  })) : null;
  const appliedRuleNode = iam.ruleSource
    ? h('div', { class: 'row wrap' },
      badge(ruleSourceLabel(iam.ruleSource, groupsList), iam.ruleSource === 'user' ? 'accent' : (String(iam.ruleSource).startsWith('group:') ? 'info' : 'neutral'), { size: 'sm' }),
      policySourceBadges(d.groupsInfo || iam, { compact: true }))
    : policySourceBadges(d.groupsInfo || iam, { showDefault: true });
  const onLimit = iam.onLimit || (rule && rule.onLimit) || null;
  const caps = iam.caps || {};
  const fineCaps = rule && rule.type === 'limit' ? ruleAmounts(rule, ccy) : null;
  const meteredRow = !iam.protected
    ? ((rule && rule.meteredServices) || (iam.serviceAccount && iam.meteredServices) || null)
    : null;
  return card({
    title: iam.serviceAccount ? t('Cap and access') : (wide ? t('AI service access ({services})', { services: serviceNames(services) }) : t('Antigravity access (IAM)')),
    subtitle: iam.serviceAccount ? t('A cap on this account alerts unless you choose Block. Blocking denies AI services only; the account keeps every other permission.')
      : (wide ? t('Stops or restores the services of the cap policy. Services that are not listed stay available.') : t('Stops or restores Antigravity coding IDE permissions (businessaicode.*) while keeping Gemini Enterprise web chat enabled.')),
    actions: actions.length ? h('div', { class: 'row' }, actions) : null,
    body: h('div', { class: 'stack' },
      qb && qb.hasSplit ? quotaMiniBar(qb, ccy, { kpi: true }) : null,
      kv([
        [t('State'), iamBadge(iam)],
        iam.reason ? [t('Reason'), reasonLabel(iam.reason)] : null,
        onLimit && !iam.protected ? [t('When the cap is reached'), t(ON_LIMIT_LABELS[onLimit] || onLimit)] : null,
        meteredRow ? [t('Services that count toward the cap'), serviceNames(meteredRow)] : null,
        iam.serviceAccount && !iam.protected && isNum(caps.costCap) && caps.costCap > 0 ? [t('Cost cap'), fmt.currency(caps.costCap, ccy)] : null,
        fineCaps ? [t('Caps in detail'), fineCaps] : null,
        (iam.unappliedServices || []).length ? [t('Not denied yet'), t('{services}: denied from the next enforcement run', { services: serviceNames(iam.unappliedServices) })] : null,
        appliedRuleNode ? [t('Applied rule'), appliedRuleNode] : null,
        groupChips ? [t('Groups'), groupChips] : null,
        ruleCell ? [t('Exception rule'), ruleCell] : null,
        period ? [t('Cap period'), period] : null,
        iam.capScope ? [t('Multi-project scope'), h('span', null, scopeLabel, projList.length > 1 ? ` (${t('{n} projects', { n: fmt.int(projList.length) })})` : '')] : null,
        iam.credit ? [t('Free credit this week'), `${usdText(iam.credit.freeUsedWeek)} / ${usdText(iam.credit.creditWeek)}`] : null,
        iam.credit ? [t('Paid this month'), `${usdText(iam.credit.paidMonth)} / ${budgetLabel(iam.credit.budget)}${reasons ? ` \u00b7 ${reasons}` : ''}`] : null,
        !iam.credit && isNum(iam.capUsage) ? [t('Cap usage'), `${fmt.pct(iam.capUsage, 0)}${reasons ? ` \u00b7 ${t('cap reached: {r}', { r: reasons })}` : ''}`] : null,
        !iam.credit && qb && qb.hasSplit && qb.excludeIncludedQuota ? [
          t('Included quota ({zero})', { zero: fmt.currency(0, ccy) }),
          isNum(qb.includedWaivedCost || qb.includedListValue) && (qb.includedWaivedCost || qb.includedListValue) > 0
            ? t('{tok} tokens ({reqs} requests) \u00b7 ~{v} list value saved', { tok: fmt.compact(qb.includedTokens), reqs: fmt.int(qb.includedRequests), v: _formatModelMoney(qb.includedWaivedCost || qb.includedListValue, ccy) })
            : t('{tok} tokens ({reqs} requests)', { tok: fmt.compact(qb.includedTokens), reqs: fmt.int(qb.includedRequests) }),
        ] : null,
        !iam.credit && qb && qb.hasSplit && qb.excludeIncludedQuota && qb.hasOverage ? [
          t('Billable overage'),
          t('{tok} tokens ({reqs} requests) \u00b7 {v}', { tok: fmt.compact(qb.overageTokens), reqs: fmt.int(qb.overageRequests), v: _formatModelMoney(qb.overageCost || 0, ccy) }),
        ] : null,
        !iam.credit && qb && qb.hasSplit && !qb.excludeIncludedQuota ? [
          t('Regular quota (billed)'),
          isNum(qb.includedBilledCost)
            ? t('{tok} tokens ({reqs} requests) \u00b7 {v}', { tok: fmt.compact(qb.includedTokens), reqs: fmt.int(qb.includedRequests), v: _formatModelMoney(qb.includedBilledCost, ccy) })
            : t('{tok} tokens ({reqs} requests)', { tok: fmt.compact(qb.includedTokens), reqs: fmt.int(qb.includedRequests) }),
        ] : null,
        !iam.credit && qb && qb.hasSplit && !qb.excludeIncludedQuota && qb.hasOverage ? [
          t('Overage (billed)'),
          t('{tok} tokens ({reqs} requests) \u00b7 {v}', { tok: fmt.compact(qb.overageTokens), reqs: fmt.int(qb.overageRequests), v: _formatModelMoney(qb.overageCost || 0, ccy) }),
        ] : null,
        !iam.credit && !(qb && qb.hasSplit) && isNum(iam.estimatedCost) ? [t('Cost in this cap period'), fmt.currency(iam.estimatedCost, ccy, { precise: true })] : null,
        iam.restoreAt ? [t('Access returns'), `${fmt.dateTimeDay(iam.restoreAt)} (${fmt.relative(iam.restoreAt)})`] : null,
      ]),
      remediation ? banner({ tone: 'info', title: t('Manual action required'), text: remediation }) : null,
      unmeteredNote(iam),
      !iam.serviceAccount && (iam.state === 'CAPPED_BY_TOOL' || iam.state === 'BLOCKED_BY_ADMIN') ? h('p', { class: 'cell-sub', 'data-testid': 'own-calls-only' }, t('This covers the person\'s own calls. A person who may act as a service account can still call AI services through it, and that usage is logged under the service account.')) : null,
      iam.serviceAccount ? accountNote(iam) : null),
  });
}

/** Amounts per service and per project of a rule, each with its own action when it has one. */
function ruleAmounts(rule, ccy) {
  const line = (name, c) => {
    const amount = formatProjectCapLimit(c, ccy);
    return h('div', null, `${name}: ${amount}${c.onLimit ? ` (${t(ON_LIMIT_LABELS[c.onLimit] || c.onLimit)})` : ''}`);
  };
  const rows = Object.entries(rule.serviceCaps || {}).map(([s, c]) => line(serviceNames([s]), c));
  Object.entries(rule.projectCaps || {}).forEach(([pid, c]) => {
    rows.push(line(pid, c), ...Object.entries(c.serviceCaps || {}).map(([s, x]) => line(`${pid} \u00b7 ${serviceNames([s])}`, x)));
  });
  return rows.length ? h('div', { class: 'cell-stack' }, rows) : null;
}

function formatProjectCapLimit(limit, ccy) {
  if (!limit || typeof limit !== 'object') return DASH;
  const limCcy = limit.currency || ccy || 'USD';
  const parts = [];
  if (isNum(limit.costCap) && limit.costCap > 0) parts.push(_formatModelMoney(limit.costCap, limCcy));
  if (isNum(limit.tokenCap) && limit.tokenCap > 0) parts.push(t('{n} tok', { n: fmt.compact(limit.tokenCap) }));
  if (isNum(limit.requestCap) && limit.requestCap > 0) parts.push(t('{n} req', { n: fmt.int(limit.requestCap) }));
  return parts.length ? parts.join(' \u00b7 ') : t('No limit');
}

/** User 360 card: per-project usage, Regular/Overage split, cap limit, utilization and enforcement status. */
export function userProjectsCard(d) {
  const pb = d && d.projectsBreakdown;
  if (!pb || !Array.isArray(pb.projects) || !pb.projects.length) return null;
  const ccy = pb.currency || (d.iam && d.iam.currency) || 'USD';
  const knownGroups = (d.groupsInfo && Array.isArray(d.groupsInfo.groups) && d.groupsInfo.groups.length)
    ? d.groupsInfo.groups
    : ((d.iam && Array.isArray(d.iam.groups)) ? d.iam.groups : []);
  const rows = pb.projects.map((p) => {
    const cap = p.cap && typeof p.cap === 'object' ? p.cap : {};
    const limit = p.limit || cap.limit || null;
    const utilPct = isNum(p.utilizationPct) ? p.utilizationPct : (isNum(cap.utilizationPct) ? cap.utilizationPct : null);
    const overCap = Boolean(p.overCap || cap.overCap);
    const reasons = p.overCapReasons || cap.overCapReasons || [];
    const rawEnf = p.enforcementStatus || cap.enforcementStatus || null;
    const rawStatus = p.status || cap.status || null;
    const blockedServices = p.blockedServices || cap.blockedServices || [];
    return {
      ...p,
      limit,
      utilPct,
      overCap,
      overCapReasons: reasons,
      enforcementStatus: rawEnf,
      capStatus: rawStatus,
      blockedServices,
    };
  });
  return card({
    title: t('Usage & caps by project'),
    subtitle: pb.multiProject
      ? t('{n} projects · per-project Regular/Overage spend and cap utilization', { n: fmt.int(rows.length) })
      : t('Per-project Regular/Overage spend and cap utilization'),
    flush: true,
    body: dataTable({
      columns: [
        {
          key: 'project', label: t('Project'),
          render: (p) => h('div', { class: 'cell-stack' },
            h('div', { class: 'row' },
              h('span', { class: 'cell-mono cell-main' }, p.project || DASH),
              typeof p.managed === 'boolean'
                ? h('span', { class: ['quota-pill', p.managed ? 'waived' : 'mixed'] }, p.managed ? t('Managed') : t('External'))
                : null)),
          value: (p) => p.project || '',
        },
        { key: 'requests', label: t('Requests'), align: 'num', format: fmt.int },
        { key: 'tokens', label: t('Tokens'), align: 'num', format: fmt.compact },
        {
          key: 'estimatedCost', label: t('Estimated cost'), align: 'num',
          render: (p) => withMetering(quotaCostCell(p, ccy, { showSub: true }), p),
          value: (p) => (isNum(p.estimatedCost) ? p.estimatedCost : -1),
        },
        ...meteringColumns(rows, { exportOnly: true }),
        {
          key: 'limit', label: t('Cap limit'), align: 'num', sortable: false,
          render: (p) => h('div', { class: 'cell-stack', style: 'align-items:flex-end' },
            h('span', { class: 'tabular' }, formatProjectCapLimit(p.limit, ccy)),
            p.limit && p.limit.source ? h('span', { class: 'cell-sub' }, ruleSourceLabel(p.limit.source, knownGroups)) : null),
        },
        {
          key: 'utilPct', label: t('Utilization'), align: 'num',
          render: (p) => {
            if (!isNum(p.utilPct)) return h('span', { class: 'text-muted' }, DASH);
            const ratio = Math.max(0, p.utilPct / 100);
            const tone = ratio >= 1 ? 'danger' : (ratio >= 0.8 ? 'warning' : 'success');
            return h('div', { class: 'share-cell' }, progress(Math.min(1, ratio), tone), h('span', { class: 'tabular' }, `${Math.round(p.utilPct)}%`));
          },
          value: (p) => (isNum(p.utilPct) ? p.utilPct : -1),
        },
        {
          key: 'enforcementStatus', label: t('Status'), sortable: false,
          render: (p) => {
            const blocked = Array.isArray(p.blockedServices) && p.blockedServices.length;
            const reasonsText = (p.overCapReasons || []).map((r) => t(CAP_REASON_LABELS[r] || r)).join(', ');
            const activeEnf = p.enforcementStatus && p.enforcementStatus !== 'none' ? p.enforcementStatus : null;
            const st = p.capStatus && p.capStatus !== 'none' ? p.capStatus : null;
            let pill;
            let sub = null;
            if (blocked || st === 'blocked') {
              pill = badge(t('Blocked'), 'danger', { size: 'sm', dot: true, title: blocked ? p.blockedServices.join(', ') : null });
            } else if (st === 'suspended') {
              pill = statusBadge('suspended', { size: 'sm' });
              if (activeEnf && activeEnf !== 'suspended') sub = statusBadge(activeEnf, { size: 'sm' });
            } else if (activeEnf === 'enforced' || activeEnf === 'propagating') {
              pill = statusBadge(activeEnf, { size: 'sm' });
              if (reasonsText) pill.title = reasonsText;
            } else if (p.overCap || st === 'over_cap') {
              pill = badge(t('Over cap'), 'warning', { size: 'sm', dot: true, title: reasonsText || null });
              if (activeEnf === 'notify_only') sub = h('span', { class: 'cell-sub' }, t('Notify only'));
            } else if (activeEnf) {
              pill = statusBadge(activeEnf, { size: 'sm' });
            } else if (st && st !== 'active' && st !== 'ok' && st !== 'within_cap') {
              pill = statusBadge(st, { size: 'sm' });
            } else {
              pill = badge(t('Within cap'), 'success', { size: 'sm', dot: true });
            }
            return h('div', { class: 'cell-stack' },
              pill,
              sub,
              blocked ? h('span', { class: 'cell-sub cell-mono' }, p.blockedServices.join(', ')) : null);
          },
        },
      ],
      rows,
      searchable: false,
      pageSize: 8,
      initialSort: { key: 'estimatedCost', dir: 'desc' },
    }),
  });
}

/** User 360 card: Effective Policy Source precedence chain, priority groups, exclusions & shared pools. */
function userGroupsCard(d) {
  const gi = d && d.groupsInfo;
  if (!gi || typeof gi !== 'object') return null;
  const groups = Array.isArray(gi.groups) ? gi.groups : [];
  const excluded = Array.isArray(gi.excludedFrom) ? gi.excludedFrom : [];
  const pools = Array.isArray(gi.sharedPools) ? gi.sharedPools : [];
  const hasMeta = Boolean(gi.effectiveSource || gi.comparedToDefault || groups.length || excluded.length || pools.length);
  if (!hasMeta) return null;

  const chainEl = policyChain(gi, d.iam);
  const ruleLabel = (g) => {
    if (g.blocked) return badge(t('Blocked'), 'danger', { size: 'sm', dot: true });
    if (g.ruleType === 'exempt' || g.ruleType === 'allow') return badge(t('Exempt'), 'accent', { size: 'sm' });
    if (g.hasRule) return badge(g.ruleType === 'per_project' ? t('Per-project cap') : t('Group cap'), 'info', { size: 'sm' });
    return badge(t('No rule'), 'neutral', { size: 'sm' });
  };

  return card({
    title: t('Effective policy & priority groups'),
    subtitle: t('Precedence: individual override > highest-priority matching group > workspace default'),
    body: h('div', { class: 'stack' },
      chainEl,
      groups.length ? dataTable({
        columns: [
          {
            key: 'priority', label: t('Priority'), align: 'num',
            render: (g) => {
              const p = isNum(g.priority) ? g.priority : 100;
              const cls = p <= 10 ? 'prio-high' : (p <= 50 ? 'prio-mid' : 'prio-low');
              return h('span', { class: ['agy-prio-badge', cls] }, `#${p}`);
            },
            value: (g) => (isNum(g.priority) ? g.priority : 999),
          },
          {
            key: 'name', label: t('Group'),
            render: (g) => h('div', { class: 'row wrap' },
              h('span', { class: 'cell-main' }, g.name || g.id || DASH),
              gi.matchedGroupId && g.id === gi.matchedGroupId ? badge(t('Active rule'), 'success', { size: 'sm', dot: true }) : null),
            value: (g) => g.name || g.id || '',
          },
          { key: 'ruleType', label: t('Rule'), sortable: false, render: ruleLabel },
          {
            key: 'pool', label: t('Shared pool'), sortable: false,
            render: (g) => {
              if (!g.pool) return h('span', { class: 'text-muted' }, DASH);
              if (g.pool === 'shared') return badge(t('Shared pool'), 'info', { size: 'sm' });
              if (g.pool === 'per_member') return badge(t('Per member'), 'neutral', { size: 'sm' });
              return badge(String(g.pool), 'info', { size: 'sm' });
            },
          },
        ],
        rows: groups,
        searchable: false,
        pageSize: 6,
        initialSort: { key: 'priority', dir: 'asc' },
      }) : null,
      (excluded.length || pools.length || gi.effectiveCapRuleSource || gi.effectiveBlockSource) ? kv([
        gi.effectiveCapRuleSource ? [t('Effective cap source'), ruleSourceLabel(gi.effectiveCapRuleSource, groups)] : null,
        gi.effectiveBlockSource ? [t('Effective block source'), ruleSourceLabel(gi.effectiveBlockSource, groups)] : null,
        excluded.length ? [t('Excluded from groups'), h('div', { class: 'chips' }, excluded.map((x) => h('span', { class: 'chip' }, x)))] : null,
        pools.length ? [t('Shared pools'), h('div', { class: 'chips' }, pools.map((x) => h('span', { class: 'chip' }, x)))] : null,
      ]) : null),
  });
}

async function allAiAccessAction(drawer, d, action, onChanged) {
  if (!requireAdmin(action === 'block_all' ? t('Block all AI access') : t('Restore AI access'), 'Caps API users:write')) return;
  const email = d.user.email;
  const blocking = action === 'block_all';
  const blocked = (d.iam && d.iam.aiBlocked) || {};
  // Only a block made before the Caps API took over removed project roles; those are given back on restore.
  const legacyRoles = (blocked.removedRoles || []).length ? (blocked.restoreRoles || []).join(', ') : '';
  const message = blocking
    ? t('The Caps API will deny {email} Antigravity, Gemini Platform and Gemini Enterprise with an IAM deny policy (project roles are not removed). Active dashboard sessions end immediately and dashboard sign-ins are blocked until access is restored.', { email })
    : (legacyRoles
      ? t('The Caps API block is lifted and dashboard sign-in is restored for {email}. Project AI IAM roles removed before the Caps API took over ({roles}) are given back.', { email, roles: legacyRoles })
      : t('The Caps API block is lifted and dashboard sign-in is restored for {email}. No project role is changed.', { email }));
  const ok = await confirmDialog({
    title: blocking ? t('Block all AI access') : t('Restore AI access'),
    message,
    confirmLabel: blocking ? t('Block all AI access') : t('Restore AI access'),
    tone: blocking ? 'danger' : 'primary',
    requireText: blocking ? 'BLOCK' : null,
  });
  if (!ok) return;
  try {
    const res = await (blocking ? postConfirmed : postAction)('/api/v1/users/access-action', { uid: d.user.uid, email, action });
    if (!res) return;
    const r = res.data || {};
    const target = r.email || email || DASH;
    const warn = (r.warnings || []).map((w) => serverText(w)).join(' ');
    if (blocking) {
      const count = (r.removedRoles || []).length;
      toast({
        title: t('All AI access blocked'),
        text: warn
          ? `${target}: ${warn}`
          : (count > 0
            ? t('{email}: {n} project AI IAM role(s) removed and dashboard access revoked.', { email: target, n: fmt.int(count) })
            : t('{email}: AI access denied via Caps API and dashboard sign-in blocked.', { email: target })),
        tone: warn ? 'warning' : 'success',
        timeout: warn ? 10000 : 5000,
      });
    } else {
      const restored = (r.restoredRoles || []).filter(Boolean);
      toast({
        title: t('AI access restored'),
        text: restored.length > 0
          ? t('{email}: restored {roles} and unblocked dashboard sign-in.', { email: target, roles: restored.join(', ') })
          : t('{email}: AI access restored and dashboard sign-in unblocked.', { email: target }),
        tone: 'success',
      });
    }
    drawer.close();
    if (onChanged) onChanged();
  } catch (err) {
    toast(writeErrorToast(err, t('Action refused')));
  }
}

async function userAction(drawer, d, action, onChanged) {
  if (!requireAdmin(action === 'allow' ? t('Allow / Restore Antigravity access') : t('Disallow Antigravity access'), 'resourcemanager.projects.setIamPolicy')) return;
  const email = d.user.email;
  const capped = d.iam && d.iam.state === 'CAPPED_BY_TOOL';
  const allowEnd = d.iam && d.iam.capPeriod ? d.iam.capPeriod.end : null;
  let message;
  if (action === 'disallow') message = t('{email} is added to the Caps API deny policy, and an always-block exception rule is recorded. Enforcement runs will not re-enable this user until the rule is removed.', { email });
  else if (capped && allowEnd) message = t('{email} gets Antigravity access back now and keeps it until {time}, even above the cap. An allow rule until then is recorded; you can revoke it earlier in the user details or under Review & access.', { email, time: fmt.dateTimeDay(allowEnd) });
  else if (capped) message = t('{email} gets Antigravity access back now and keeps it for the rest of the settlement period, even above the cap. An allowed-this-period exception rule is recorded.', { email });
  else message = t('{email} is removed from the Caps API deny policy, so Antigravity access comes back. Project IAM roles are not changed.', { email });
  const ok = await confirmDialog({
    title: action === 'allow' ? (capped ? t('Restore Antigravity access') : t('Allow Antigravity access')) : t('Disallow Antigravity access'),
    message,
    confirmLabel: action === 'allow' ? (capped ? t('Restore') : t('Allow')) : t('Disallow'),
    tone: action === 'allow' ? 'primary' : 'danger',
    requireText: action === 'disallow' ? 'DISALLOW' : null,
  });
  if (!ok) return;
  try {
    // The email lets the BFF read just this person's state instead of the whole status (it is checked against uid).
    const res = await (action === 'allow' ? postAction : postConfirmed)('/api/v1/governance/antigravity/user-action', { uid: d.user.uid, action, email: email || undefined });
    if (!res) return;
    const r = res.data;
    toast({ title: t('IAM policy updated'), text: `${r.email}: ${t(IAM_STATE_LABELS[r.previousState] || r.previousState)} \u2192 ${t(IAM_STATE_LABELS[r.newState] || r.newState)}`, tone: 'success' });
    drawer.close();
    if (onChanged) onChanged();
  } catch (err) {
    toast(writeErrorToast(err, t('Action refused')));
  }
}

export const FILTER_NAMES = {
  pi_jailbreak: 'Prompt injection and jailbreak',
  sdp: 'Sensitive data protection',
  rai: 'Responsible AI',
  malicious_uri: 'Malicious URLs',
  csam: 'CSAM',
};

export function filterName(key) {
  return t(FILTER_NAMES[key] || key);
}

/**
 * Interactive modal for connecting uncovered workspace projects to the Caps API:
 * - Diagnoses exact cause (Caps API SA IAM missing vs SCAN_PROJECTS)
 * - Direct one-click IAM apply on projects/org where Control Plane SA has setIamPolicy
 * - Instant one-click Exclude for temporary/test projects
 * - Copy-ready gcloud (projects), gcloud (organization), and prepare.sh commands
 * - One-click Re-check coverage (refreshes Caps API discovery cache)
 */
/**
 * Project Caps API onboarding modal:
 * - Step 1: Choose connection method (Selected projects via Project Owner vs Organization-wide once via Org Admin)
 * - Step 2: Check/uncheck uncovered projects to dynamically build the exact copy-ready gcloud command, or apply/exclude directly
 * - Step 3: Clear 1-2-3 Cloud Shell walkthrough with copyable command (zero horizontal clipping) + collapsible advanced details
 */
const _SAFE_PROJ_RE = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const _SAFE_DATASET_RE = /^[A-Za-z0-9_]{1,1024}$/;
const _SAFE_ROLE_RE = /^roles\/[a-zA-Z0-9._-]+$/;
const _SAFE_SA_RE = /^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.iam\.gserviceaccount\.com$/;
const _SAFE_TOKEN_RE = /^[a-z][a-z0-9-]{1,62}$/;
const _SAFE_ORG_RE = /^\d{1,30}$/;

function _buildDynamicProjectsCommand(d, selectedPids) {
  const hub = (d && d.hub) || {};
  const roles = (d && d.roles) || {};
  const apiRoles = (Array.isArray(roles.api) ? roles.api : []).filter((r) => _SAFE_ROLE_RE.test(String(r)));
  const enfRoles = (Array.isArray(roles.enforcer) ? roles.enforcer : []).filter((r) => _SAFE_ROLE_RE.test(String(r)));
  const apiSa = _SAFE_SA_RE.test(String(hub.runtimeServiceAccount || '')) ? hub.runtimeServiceAccount : '';
  const enfSa = _SAFE_SA_RE.test(String(hub.enforcerServiceAccount || '')) ? hub.enforcerServiceAccount : '';
  const pids = (selectedPids || []).filter((p) => _SAFE_PROJ_RE.test(String(p)));
  if (!pids.length) return '';
  if (!apiRoles.length || !enfRoles.length || !apiSa || !enfSa) {
    return (d && d.commands && d.commands.gcloudProjects) || '';
  }
  const lines = [
    `for P in ${pids.join(' ')}; do`,
    '  echo "==> [$P] Granting Caps API IAM roles and enabling Vertex AI logging..."',
    `  for R in ${apiRoles.join(' ')}; do`,
    `    gcloud projects add-iam-policy-binding "$P" --member="serviceAccount:${apiSa}" --role="$R" --condition=None --quiet --format=none >/dev/null`,
    '  done',
    `  for R in ${enfRoles.join(' ')}; do`,
    `    gcloud projects add-iam-policy-binding "$P" --member="serviceAccount:${enfSa}" --role="$R" --condition=None --quiet --format=none >/dev/null`,
    '  done',
    '  curl -sS -o /dev/null -X POST -H "Authorization: Bearer $(gcloud auth print-access-token)" -H "x-goog-user-project: $P" -H "Content-Type: application/json" "https://aiplatform.googleapis.com/v1beta1/projects/$P:setPublisherModelConfig" -d \'{"publisherModelConfig":{"inferenceEventLoggingConfig":{"state":"ENABLED"}}}\' || true',
    '  echo "    [OK] $P done"',
    'done',
  ];
  if (d.capsScanAllProjects !== true) {
    const hubProj = _SAFE_PROJ_RE.test(String(hub.projectId || '')) ? hub.projectId : '';
    const region = _SAFE_TOKEN_RE.test(String(hub.region || '')) ? hub.region : 'asia-northeast3';
    const svc = _SAFE_TOKEN_RE.test(String(hub.serviceName || '')) ? hub.serviceName : 'gcp-ai-usage-caps-api';
    const job = _SAFE_TOKEN_RE.test(String(hub.enforcerJob || '')) ? hub.enforcerJob : 'gcp-ai-usage-caps-api-enforcer';
    if (hubProj) {
      lines.push(
        '',
        '# Enable automatic project discovery in Caps API',
        `gcloud run services update ${svc} --project=${hubProj} --region=${region} --update-env-vars=SCAN_ALL_PROJECTS=true`,
        `gcloud run jobs update ${job} --project=${hubProj} --region=${region} --update-env-vars=SCAN_ALL_PROJECTS=true`,
      );
    }
  }
  return lines.join('\n');
}

export function openCapsOnboardingModal(ctx, { projects = null, onChanged = null } = {}) {
  const host = h('div', { class: 'stack' }, skeleton('lines'));
  let mode = 'projects'; // 'projects' | 'org'
  const selected = new Set();
  let initializedSelection = false;
  let latestPlan = null;
  let dirty = false;
  let closed = false;
  let loadAc = null;
  let m = null;
  const isAlive = () => !closed && Boolean(m && m.dialog.isConnected);

  const notifyChanged = async () => {
    dirty = true;
    if (ctx && typeof ctx.reloadBootstrap === 'function') {
      try { await ctx.reloadBootstrap(); } catch (e) { /* keep current bootstrap */ }
    }
  };

  const loadPlan = async (refresh = false) => {
    if (loadAc) loadAc.abort();
    const ac = new AbortController();
    loadAc = ac;
    mount(host, skeleton('lines'));
    const params = {};
    if (Array.isArray(projects) && projects.length && !refresh) params.projects = projects.join(',');
    if (refresh) params.refresh = '1';
    try {
      const res = await api.get('/api/v1/governance/antigravity/caps-onboarding', params, { signal: ac.signal });
      if (ac.signal.aborted || !isAlive()) return;
      latestPlan = res.data || {};
      const validIds = new Set((latestPlan.projects || []).map((p) => p.id));
      if (!initializedSelection) {
        validIds.forEach((id) => selected.add(id));
        initializedSelection = true;
      } else {
        Array.from(selected).forEach((id) => { if (!validIds.has(id)) selected.delete(id); });
        if (selected.size === 0) validIds.forEach((id) => selected.add(id));
      }
      renderPlan(latestPlan);
    } catch (err) {
      if (isAbort(err) || ac.signal.aborted || !isAlive()) return;
      mount(host, errorState(err, { compact: true, onRetry: () => loadPlan(true) }));
    }
  };

  const applyIam = async (btn, payload) => {
    if (!requireAdmin(t('Apply Caps API IAM roles'))) return;
    setBusy(btn, true, t('Applying'));
    try {
      const res = await api.post('/api/v1/governance/antigravity/caps-onboarding/apply', payload);
      const d = res.data || {};
      if ((d.appliedCount || 0) > 0) {
        toast({
          title: t('IAM roles applied'),
          text: t('{n} target(s) updated. Re-checking Caps API coverage...', { n: fmt.int(d.appliedCount) }),
          tone: 'success',
          timeout: 6000,
        });
        await notifyChanged();
        await loadPlan(true);
      } else if ((d.alreadyGrantedCount || 0) > 0 && !(d.permissionDeniedCount || 0)) {
        toast({
          title: t('IAM roles already present'),
          text: t('Re-checking Caps API project discovery...'),
          tone: 'info',
          timeout: 5000,
        });
        await loadPlan(true);
      } else {
        toast({
          title: t('Project Owner permission required'),
          text: t('The dashboard service account cannot modify IAM on the selected project(s). Copy and run the gcloud command below in Cloud Shell.'),
          tone: 'warning',
          timeout: 8000,
        });
        setBusy(btn, false);
      }
    } catch (err) {
      toast({ title: t('Could not apply IAM roles'), text: errorText(err), tone: 'danger', timeout: 8000 });
      setBusy(btn, false);
    }
  };

  const excludeList = async (btn, pids) => {
    if (!requireAdmin(t('Exclude workspace projects'))) return;
    if (pids.length > 1) {
      const ok = await confirmDialog({
        title: t('Exclude {n} projects from workspace scan?', { n: fmt.int(pids.length) }),
        message: t('Excluded projects ({projects}) will be hidden from dashboards and cap coverage warnings. You can restore them anytime in Settings \u2192 Workspace and data sources.', { projects: pids.join(', ') }),
        confirmLabel: t('Exclude projects'),
      });
      if (!ok) return;
    }
    setBusy(btn, true, t('Excluding'));
    try {
      await api.post('/api/v1/scope/projects/exclude', { projects: pids, excluded: true });
      toast({
        title: pids.length === 1 ? t('Project excluded') : t('{n} projects excluded', { n: fmt.int(pids.length) }),
        text: pids.join(', '),
        tone: 'success',
      });
      await notifyChanged();
      await loadPlan(true);
    } catch (err) {
      toast({ title: t('Could not exclude project'), text: errorText(err), tone: 'danger', timeout: 7000 });
      setBusy(btn, false);
    }
  };

  const renderPlan = (d) => {
    const projs = Array.isArray(d.projects) ? d.projects : [];
    const hub = d.hub || {};
    const cmds = d.commands || {};
    const admin = isAdmin();
    const safeOrgId = _SAFE_ORG_RE.test(String(hub.orgId || '').trim()) ? String(hub.orgId).trim() : '';
    const hasOrgCmd = Boolean(cmds.gcloudOrg && safeOrgId);
    if (mode === 'org' && !hasOrgCmd) mode = 'projects';

    const buildPrepareCmd = (isOrg, picked, iamCode) => {
      const hubProj = _SAFE_PROJ_RE.test(String(hub.projectId || '')) ? hub.projectId : 'HUB_PROJECT';
      const rawDs = String(hub.auditDataset || '').trim();
      const dsFlag = (rawDs && rawDs !== 'ge_analytics' && _SAFE_DATASET_RE.test(rawDs)) ? ` --dataset ${rawDs}` : '';
      const lines = ['# 1. Create BigQuery Log Router sinks (partitioned tables) & Vertex AI logging inside ~/gcp-ai-usage-caps-api'];
      if (isOrg && safeOrgId) {
        lines.push(`./scripts/prepare.sh --project ${hubProj}${dsFlag} --scope-type organization --scope-ids ${safeOrgId} --aggregated-sink`);
      } else {
        const spokes = picked.filter((p) => p !== hubProj);
        lines.push(`./scripts/prepare.sh --project ${hubProj}${dsFlag}${spokes.length ? ` --managed-projects ${spokes.join(',')}` : ''}`);
      }
      if (iamCode) {
        lines.push('', '# 2. Grant Caps API & Enforcer IAM roles so SCAN_ALL_PROJECTS picks them up without redeploying Cloud Run', iamCode);
      }
      return lines.join('\n');
    };

    if (!projs.length) {
      let extraMode = hasOrgCmd ? 'org' : 'projects';
      let customIds = '';
      const extraSlot = h('div', { class: 'onboard-cmd-box' });
      const parseIds = (raw) => Array.from(new Set(
        String(raw || '').split(/[\s,]+/).map((s) => s.trim().toLowerCase()).filter((s) => _SAFE_PROJ_RE.test(s)),
      ));
      const renderExtra = () => {
        const isOrg = extraMode === 'org' && hasOrgCmd;
        const picked = parseIds(customIds);
        const hubProj = String(hub.projectId || '').trim().toLowerCase();
        if (!isOrg && !picked.length) {
          mount(extraSlot, banner({
            tone: 'info',
            title: t('Enter spoke project IDs to generate commands'),
            text: t('Type one or more GCP project IDs above (separated by spaces or commas), or switch to organization-wide connection.'),
          }));
          return;
        }
        const spokes = isOrg ? [] : picked.filter((p) => p !== hubProj);
        if (!isOrg && !spokes.length) {
          mount(extraSlot, banner({
            tone: 'warning',
            title: t('Enter at least one spoke project ID'),
            text: t('{hub} is already the hub project. Enter one or more spoke project IDs to connect, or switch to organization-wide connection.', { hub: hubProj }),
          }));
          return;
        }
        const iamCode = isOrg ? (cmds.gcloudOrg || '') : _buildDynamicProjectsCommand(d, spokes);
        mount(extraSlot,
          h('p', { class: 'onboard-hint' }, t('Recommended for production: creates BigQuery Log Router sinks (partitioned tables), real-time Pub/Sub, IAM roles, and Vertex AI inference logging. Run from the gcp-ai-usage-caps-api directory in Cloud Shell.')),
          codeBlock(buildPrepareCmd(isOrg, spokes, iamCode), { copy: true, wrap: false }));
      };
      const idInput = h('input', {
        type: 'text',
        class: 'input',
        placeholder: 'spoke-project-1, spoke-project-2',
        'aria-label': t('New spoke project IDs'),
        oninput: (ev) => { customIds = ev.target.value; renderExtra(); },
      });
      const inputRow = h('div', { class: 'onboard-step-block' },
        h('label', { class: 'onboard-hint' }, t('Spoke project IDs to add (comma or space separated)')),
        idInput);
      const syncInputVis = () => { inputRow.hidden = extraMode === 'org'; };
      const modeSeg = hasOrgCmd ? segmented([
        { value: 'org', label: t('Connect entire organization once') },
        { value: 'projects', label: t('Connect specific project IDs') },
      ], extraMode, (v) => { extraMode = v; syncInputVis(); renderExtra(); }) : null;
      syncInputVis();
      renderExtra();
      mount(host,
        banner({
          tone: d.truncated ? 'info' : 'success',
          title: d.truncated
            ? t('First {checked} of {workspaceTotal} workspace projects are covered by Caps API', {
              checked: fmt.int(d.totalProjects || 0),
              workspaceTotal: fmt.int(d.workspaceTotalProjects || d.totalProjects || 0),
            })
            : t('All active workspace projects are covered by Caps API'),
          text: d.truncated
            ? t('{covered}/{checked} sampled projects are tracked and enforced (coverage checks up to {checked} of {workspaceTotal} workspace projects).', {
              covered: fmt.int(d.coveredCount || d.totalProjects || 0),
              checked: fmt.int(d.totalProjects || 0),
              workspaceTotal: fmt.int(d.workspaceTotalProjects || d.totalProjects || 0),
            })
            : t('{covered}/{total} active projects are tracked and enforced.', {
              covered: fmt.int(d.coveredCount || d.totalProjects || 0),
              total: fmt.int(d.totalProjects || 0),
            }),
        }),
        h('div', { class: 'onboard-step-block' },
          h('div', { class: 'onboard-step-head' },
            h('span', { class: 'onboard-step-num' }, '+'),
            h('span', { class: 'onboard-step-title' }, t('Add new spoke projects or connect entire organization'))),
          modeSeg,
          inputRow,
          extraSlot));
      return;
    }

    const introNote = h('div', { class: 'onboard-intro' },
      icon('info', { size: 15 }),
      h('span', null, d.cause === 'iam_missing'
        ? t('Grant IAM read roles to the Caps API service accounts once, and uncovered projects join automatically without redeploying. Exclude temporary test projects anytime.')
        : t('Grant IAM roles to the Caps API service accounts and enable automatic project discovery so uncovered projects join cap tracking.')));

    // Step 1: Clear 2-option connection mode picker
    const modeCards = h('div', { class: ['onboard-mode-grid', hasOrgCmd ? '' : 'single'], role: 'radiogroup', 'aria-label': t('Connection method') });
    const makeModeCard = (key, titleText, roleBadgeText, descText, tipText, recommended = false) => {
      const active = mode === key;
      const helpBadge = tipText ? h('span', {
        class: 'info-tip',
        'data-tip': tipText,
        tabindex: 0,
        role: 'img',
        'aria-label': tipText,
        onclick: (ev) => ev.stopPropagation(),
      }, icon('help', { size: 14 })) : null;
      const el = h('button', {
        type: 'button',
        role: 'radio',
        'aria-checked': active ? 'true' : 'false',
        class: ['onboard-mode-card', active ? 'active' : ''],
        onclick: () => {
          if (mode === key) return;
          mode = key;
          renderPlan(d);
        },
      },
        h('div', { class: 'onboard-mode-top' },
          h('span', { class: 'onboard-mode-radio', 'aria-hidden': 'true' }),
          h('span', { class: 'onboard-mode-title' }, titleText),
          helpBadge,
          recommended ? badge(t('Recommended'), 'info', { size: 'sm' }) : null),
        h('div', { class: 'onboard-mode-role' }, badge(roleBadgeText, active ? 'info' : 'neutral', { size: 'sm' })),
        h('p', { class: 'onboard-mode-desc' }, descText));
      return el;
    };
    modeCards.append(
      makeModeCard(
        'projects',
        t('Connect selected projects only'),
        t('For Project Owner'),
        t('Check the projects you want to connect below. Grants IAM roles and enables Vertex AI logging only on checked projects.'),
        t('Prerequisites: Project Owner on the selected spoke projects + Owner (or BigQuery/Pub/Sub Admin) on the hub project. No organization admin permission required.'),
      ),
    );
    if (hasOrgCmd) {
      modeCards.append(
        makeModeCard(
          'org',
          t('Connect entire organization once'),
          t('For Organization Admin'),
          t('Run one command on organizations/{org} so all current and future projects connect automatically via IAM inheritance.', { org: hub.orgId }),
          t('Prerequisites: Organization Admin (or Org IAM Admin + Org Role Admin), Org Logging Config Writer (for --aggregated-sink), Org IAM Deny Admin (for blocking), plus Hub Project Owner. Typically run once by the landing zone / org admin.'),
          true,
        ),
      );
    }

    const step1 = h('div', { class: 'onboard-step-block' },
      h('div', { class: 'onboard-step-head' },
        h('span', { class: 'onboard-step-num' }, '1'),
        h('span', { class: 'onboard-step-title' }, t('Choose connection method'))),
      modeCards);

    // Step 3 primary slot (BigQuery sink prepare.sh) & quick-test slot (gcloud IAM-only) — both update live with checkboxes
    const prepSlot = h('div', { class: 'onboard-cmd-box' });
    const cmdSlot = h('div', { class: 'onboard-cmd-box' });
    const selCountEl = h('span', { class: 'onboard-sel-count' });

    const renderCommandArea = () => {
      const picked = projs.map((p) => p.id).filter((id) => selected.has(id));
      selCountEl.textContent = t('{selected} of {total} selected', { selected: fmt.int(picked.length), total: fmt.int(projs.length) });

      const isOrg = mode === 'org' && hasOrgCmd;
      const code = isOrg ? (cmds.gcloudOrg || '') : _buildDynamicProjectsCommand(d, picked);
      const reqRole = isOrg ? t('Organization IAM Admin') : t('Project Owner');

      const cloudShellLink = h('a', {
        href: 'https://shell.cloud.google.com/',
        target: '_blank',
        rel: 'noopener noreferrer',
        class: 'btn btn-secondary btn-xs onboard-shell-link',
      }, icon('terminal', { size: 13 }), t('Open Cloud Shell'), icon('external', { size: 12 }));

      const guide = h('ol', { class: 'onboard-guide' },
        h('li', null,
          h('span', { class: 'onboard-guide-step' }, t('Open Cloud Shell in Google Cloud Console')),
          h('span', { class: 'onboard-guide-meta' }, badge(t('Required: {role}', { role: reqRole }), 'neutral', { size: 'sm' }), cloudShellLink)),
        h('li', null,
          h('span', { class: 'onboard-guide-step' }, isOrg
            ? t('Copy the command below, paste it into Cloud Shell, and press Enter (applies once across organizations/{org}).', { org: hub.orgId })
            : t('Copy the command below, paste it into Cloud Shell, and press Enter (grants IAM roles and enables Vertex AI logging quietly).'))),
        h('li', null,
          h('span', { class: 'onboard-guide-step' }, t('After seeing the done message, click "Re-check coverage" at the bottom left.'))));

      if (!isOrg && !picked.length) {
        const emptyWarn = banner({
          tone: 'warning',
          title: t('No projects selected'),
          text: t('Check at least one project in step 2 to generate the Cloud Shell command.'),
        });
        mount(prepSlot, emptyWarn.cloneNode(true));
        mount(cmdSlot, guide, emptyWarn);
        return;
      }

      const orgDirectBtn = (isOrg && admin && d.canApplyOrg && hub.orgId)
        ? button({
          label: t('Apply directly from dashboard'),
          icon: 'globe',
          size: 'sm',
          variant: 'primary',
          onClick: (ev) => applyIam(ev.currentTarget, { scope: 'organization' }),
        })
        : null;

      mount(prepSlot,
        h('p', { class: 'onboard-hint' }, t('Recommended for production: creates BigQuery Log Router sinks (partitioned tables), real-time Pub/Sub, IAM roles, and Vertex AI inference logging. Run from the gcp-ai-usage-caps-api directory in Cloud Shell.')),
        codeBlock(buildPrepareCmd(isOrg, picked, code), { copy: true, wrap: false }));

      mount(cmdSlot,
        orgDirectBtn ? h('div', { class: 'onboard-direct-bar' },
          h('span', { class: 'cell-sub' }, t('The dashboard service account already has Organization IAM Admin permission.')),
          orgDirectBtn) : null,
        guide,
        codeBlock(code, { copy: true, wrap: false }));
    };

    // Step 2: Interactive project checklist (with live checkbox binding to Step 3 command!)
    const allChecked = projs.every((p) => selected.has(p.id));
    const selectAllInput = h('input', { type: 'checkbox', checked: allChecked, 'aria-label': t('Select all uncovered projects') });
    const rowInputs = [];
    selectAllInput.addEventListener('change', () => {
      if (selectAllInput.checked) projs.forEach((p) => selected.add(p.id));
      else selected.clear();
      rowInputs.forEach(({ id, input, row }) => {
        const on = selected.has(id);
        input.checked = on;
        row.classList.toggle('checked', on);
      });
      renderCommandArea();
    });

    const authPids = projs.filter((p) => p.canApplyIam).map((p) => p.id);
    const bulkActions = [];
    if (admin && authPids.length) {
      const btn = button({
        label: t('Connect directly ({n})', { n: fmt.int(authPids.length) }),
        icon: 'check',
        size: 'xs',
        variant: 'primary',
      });
      btn.addEventListener('click', () => applyIam(btn, { projects: authPids, scope: 'projects' }));
      bulkActions.push(btn);
    }
    if (admin && projs.length > 1) {
      const btn = button({
        label: t('Exclude all ({n})', { n: fmt.int(projs.length) }),
        icon: 'eye-off',
        size: 'xs',
        variant: 'ghost',
      });
      btn.addEventListener('click', () => excludeList(btn, projs.map((p) => p.id)));
      bulkActions.push(btn);
    }

    const projRows = projs.map((p) => {
      const isChecked = selected.has(p.id);
      const cb = mode === 'projects'
        ? h('input', { type: 'checkbox', checked: isChecked, 'aria-label': t('Select {id}', { id: p.id }) })
        : null;
      const rowBtns = [];
      if (admin && p.canApplyIam) {
        const applyBtn = button({ label: t('Connect now'), icon: 'check', size: 'xs', variant: 'primary' });
        applyBtn.addEventListener('click', (ev) => { ev.stopPropagation(); applyIam(applyBtn, { projects: [p.id], scope: 'projects' }); });
        rowBtns.push(applyBtn);
      } else {
        rowBtns.push(badge(mode === 'org' ? t('Covered by org command') : t('Cloud Shell required'), 'neutral', {
          size: 'sm',
          title: t('Run the command below in Cloud Shell to grant IAM roles on this project.'),
        }));
      }
      if (admin) {
        const exBtn = button({ label: t('Exclude'), size: 'xs', variant: 'ghost', title: t('Exclude {id} from workspace scan', { id: p.id }) });
        exBtn.addEventListener('click', (ev) => { ev.stopPropagation(); excludeList(exBtn, [p.id]); });
        rowBtns.push(exBtn);
      }
      const row = h('div', { class: ['onboard-proj-row', mode === 'projects' && isChecked ? 'checked' : ''] },
        h('label', { class: 'onboard-proj-label' },
          cb,
          h('span', { class: 'onboard-proj-info' },
            h('span', { class: 'cell-mono fw-600' }, p.id),
            p.displayName && p.displayName !== p.id ? h('span', { class: 'cell-sub' }, p.displayName) : null)),
        h('div', { class: 'row wrap' }, ...rowBtns));
      if (cb) {
        rowInputs.push({ id: p.id, input: cb, row });
        cb.addEventListener('change', () => {
          if (cb.checked) selected.add(p.id);
          else selected.delete(p.id);
          row.classList.toggle('checked', cb.checked);
          selectAllInput.checked = projs.every((x) => selected.has(x.id));
          selectAllInput.indeterminate = selected.size > 0 && selected.size < projs.length;
          renderCommandArea();
        });
      }
      return row;
    });

    const step2 = h('div', { class: 'onboard-step-block' },
      h('div', { class: 'onboard-step-head' },
        h('span', { class: 'onboard-step-num' }, '2'),
        h('span', { class: 'onboard-step-title' }, mode === 'org'
          ? t('Uncovered projects to be included ({n})', { n: fmt.int(projs.length) })
          : t('Select projects to connect ({n})', { n: fmt.int(projs.length) })),
        h('span', { class: 'spacer' }),
        mode === 'projects' ? selCountEl : null,
        bulkActions.length ? h('div', { class: 'row wrap' }, ...bulkActions) : null),
      mode === 'projects' && projs.length > 1
        ? h('label', { class: 'onboard-select-all' }, selectAllInput, h('span', null, t('Select all')))
        : null,
      h('div', { class: 'onboard-proj-list' }, ...projRows));

    renderCommandArea();

    const step3 = h('div', { class: 'onboard-step-block' },
      h('div', { class: 'onboard-step-head' },
        h('span', { class: 'onboard-step-num' }, '3'),
        h('span', { class: 'onboard-step-title' }, t('Run in Cloud Shell — BigQuery sink + IAM (Recommended)'))),
      prepSlot);

    // Collapsible Quick / Test-only IAM-only path (Cloud Logging direct read, no BigQuery sink) + SA info
    const advDetails = h('details', { class: 'onboard-advanced' },
      h('summary', null, t('Quick / Test only (IAM + Vertex logging without BigQuery sink) & service account details')),
      h('div', { class: 'onboard-advanced-body' },
        (cmds.gcloudProjects || cmds.gcloudOrg) ? h('div', { class: 'onboard-cmd-box' },
          h('p', { class: 'onboard-hint' }, t('For small or temporary test projects only: grants IAM roles and enables Vertex AI logging without BigQuery Log Router sinks (reads Cloud Logging directly; 30-day retention).')),
          cmdSlot) : null,
        h('div', { class: 'onboard-sa-strip' },
          hub.runtimeServiceAccount ? h('div', { class: 'onboard-sa-item' },
            h('span', { class: 'ws-scope-fact-label' }, t('Caps API SA')),
            h('span', { class: 'cell-mono' }, hub.runtimeServiceAccount)) : null,
          hub.enforcerServiceAccount ? h('div', { class: 'onboard-sa-item' },
            h('span', { class: 'ws-scope-fact-label' }, t('Enforcer SA')),
            h('span', { class: 'cell-mono' }, hub.enforcerServiceAccount)) : null,
          hub.orgId ? h('div', { class: 'onboard-sa-item' },
            h('span', { class: 'ws-scope-fact-label' }, t('Organization')),
            h('span', { class: 'cell-mono' }, `organizations/${hub.orgId}`)) : null)));

    mount(host, introNote, step1, step2, step3, advDetails);
  };

  const recheckBtn = button({ label: t('Re-check coverage'), icon: 'refresh' });
  recheckBtn.addEventListener('click', async () => {
    setBusy(recheckBtn, true, t('Checking'));
    try {
      await loadPlan(true);
      if (isAlive()) await notifyChanged();
    } finally {
      if (isAlive()) setBusy(recheckBtn, false);
    }
  });
  const closeBtn = button({ label: t('Close'), variant: 'primary' });
  let notified = false;
  m = openModal({
    title: t('Connect projects to Caps API'),
    subtitle: t('Select uncovered projects or connect your entire organization in 3 quick steps.'),
    wide: true,
    body: (el) => append(el, [host]),
    footer: (el) => append(el, [recheckBtn, h('span', { class: 'spacer' }), closeBtn]),
    onClose: () => {
      closed = true;
      if (loadAc) loadAc.abort();
      if (dirty && !notified && typeof onChanged === 'function') {
        notified = true;
        onChanged();
      }
    },
  });
  closeBtn.addEventListener('click', () => m.close());
  loadPlan(false);
}

export { isNum, DASH };
