/**
 * Antigravity Controls: per-user caps on tokens, requests and estimated cost within a settlement
 * period, enforced by the Caps API with IAM deny policies (agy-admin 6-state model, safety gates G1-G7).
 * Over-cap users are suspended until the period resets, automatically (scheduled enforcement runs)
 * or after administrator review; exception rules allow, block or individually limit specific users.
 */
import { h, mount, append } from '../core/dom.js';
import { icon } from '../core/icons.js';
import { t } from '../core/i18n.js';
import { fmt, isNum, DASH, getTimezone, isoDateInZone, addDays, diffDays } from '../core/format.js';
import { api, isAbort } from '../core/api.js';
import { isAdmin, on, rangeParams, availableMonthsFor, monthRange, today, store } from '../core/state.js';
import {
  pageHeader, kpi, card, dataTable, badge, statusBadge, button, iconButton, banner, chip, segmented, selectInput, dropdownSelect, tabs, progress, userCell, confirmDialog, openModal,
  toast, setBusy, field, textInput, switchInput, emptyState, warningsNotice, errorState, skeleton, load, kv, requireAdmin, infoTip, codeBlock,
} from '../core/components.js';
import { abortReasonText, errorText, serverText, writeErrorToast } from '../core/messages.js';
import { proportionBar } from '../core/charts.js';
import {
  IAM_STATE_COLORS, IAM_STATE_LABELS, REMEDIATION, reasonLabel, openUserDrawer, pageSkeleton, rangeText,
  modelCostCell, costShareCell, filteredCostSummary, capRuleText, capPeriodText, removeExceptionRule, ruleTag,
  actionCell, quotaCostCell, extractQuota, ruleSourceLabel, quotaMiniBar, costBasisBadge, policySourceBadges, openCapsOnboardingModal, meteringColumns, meteringLine, sumMetering, withMetering,
} from './_shared.js';
import {
  SERVICE_SETTING, blockAccount, blocksAccounts, confirmPending, editAccountCap, identityBadges, identityCell, isAccount, isAccountEmail, isAgentIdentity,
  groupWarningFields, personFineFields, policyServicesField, resolutionText, patiently, postAction, postConfirmed, showInlineWriteError, stoppedByCap, unmeteredNote, saveGovernance, serviceChecks, serviceNames, ON_LIMIT_LABELS,
} from './_accounts.js';
import { capRequestsCard } from './_cap_requests.js';

const GATE_TEXT = {
  G1_POLICY_READABLE: ['Policy readable', 'The project IAM policy can be read. Failure aborts the run.'],
  G2_ANY_DETERMINATE: ['Determinate classification', 'At least one user could be classified. Failure aborts the run.'],
  G3_TELEMETRY_HEALTHY: ['Telemetry healthy', 'Usage telemetry returned records. When degraded, automatic restores are withheld.'],
  G4_CHANGE_BUDGET: ['Change budget', 'At most this many people are suspended in one run (circuit breaker); the rest follow in the next runs. Restores are never limited.'],
  G5_NON_USER_GRANT_ABSENT: ['No group or domain grants', 'Access is not granted through groups or domains. Affected users require manual action.'],
  G6_DENY_CAPACITY: ['Deny capacity', 'Google Cloud limits deny policies to 2,500 people and ~300 KiB per resource. Beyond that, the Caps API automatically shards policies and overflows extra people to folders/organization with a project-scoped tag rule (or downward to managed projects in organization/folder mode), so unrelated projects are unaffected. A warning starts at 80% of the capacity, and only suspensions beyond the total capacity wait.'],
  G7_SURGE_GUARD: ['Surge guard', 'When one run would newly suspend at least the number and the share of people set in the Caps API, nobody is suspended and the run asks for a review.'],
  // G1 as the IAM deny policy method checks it (the gate id stays G1_POLICY_READABLE).
  G1_DENY_POLICY_READABLE: ['Deny policies readable', 'The deny policy can be read at every attachment point. Failure aborts the run.'],
};

const PERIODS = [['daily', 'Daily'], ['weekly', 'Weekly'], ['monthly', 'Monthly'], ['custom', 'Custom cycle'], ['wtu_cycle', 'With GE weekly quota reset'], ['all', 'Last 90 days']];
const REASON_LABELS = {
  tokens: 'Tokens', requests: 'Requests', cost: 'Estimated cost',
  budget: 'Paid budget spent', credit: 'Weekly free credit used up', paid: 'Paid usage this week',
  unit_budget: 'Organization unit budget used up',
};
const TRIGGER_LABELS = { auto: 'Automatic', usage: 'Real-time usage', review: 'Review approval', bulk: 'Bulk apply', admin: 'Administrator', scheduler: 'Scheduler', unblock: 'Block lifted' };
const RULE_HINTS = {
  allow: 'The user is never suspended for exceeding a cap. A suspended user is restored now.',
  limit: 'The user is evaluated against these caps instead of the default policy. Empty fields keep the default cap.',
  block: 'Access to the services of the cap policy is removed now (Caps API deny policy) and stays removed until the rule is deleted.',
};
const PRICE_SOURCE_LABELS = {
  official_sku: 'Official SKU price',
  override: 'Contract / override price',
  cloud_billing_catalog: 'Cloud Billing catalog',
  billing: 'Billed price',
  catalog: 'Google price list',
  manual: 'Entered price',
  caps_api: 'Caps API price list',
};
const PRICE_SOURCE_TONES = {
  official_sku: 'info',
  override: 'accent',
  cloud_billing_catalog: 'info',
  billing: 'success',
  catalog: 'info',
  manual: 'neutral',
  caps_api: 'info',
};
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const SUSPENDED = 'CAPPED_BY_TOOL';
let activeTab = 'usage';
let nextStatusFresh = false;

function rerenderFresh(ctx) {
  if (ctx && ctx.signal && ctx.signal.aborted) return;
  nextStatusFresh = true;
  ctx.rerender();
}

export default async function render(ctx) {
  const qTab = ctx.query && typeof ctx.query.get === 'function' ? ctx.query.get('tab') : null;
  if (qTab) activeTab = qTab;
  const admin = isAdmin();
  let status = null;
  // Shared with the enforcement status card: its latest data, its refresh and a callback for the gates card.
  const hooks = { enforcement: null, refresh: null, onEnforcement: null };
  const policyBtn = button({
    label: t('Edit policy'),
    icon: 'edit',
    onClick: () => {
      if (!requireAdmin(t('Edit policy'))) return;
      if (status) editPolicy(ctx, status.policy || {});
    },
  });
  const dryBtn = button({
    label: t('Dry run'),
    icon: 'play',
    onClick: () => {
      if (!requireAdmin(t('Dry run'), 'resourcemanager.projects.getIamPolicy')) return;
      if (status) runEnforce(ctx, status, true, dryBtn, hooks);
    },
  });
  const runBtn = button({
    label: t('Run enforcement now'),
    icon: 'zap',
    variant: 'primary',
    onClick: () => {
      if (!requireAdmin(t('Run enforcement now'), 'resourcemanager.projects.setIamPolicy')) return;
      if (status) runEnforce(ctx, status, false, runBtn, hooks);
    },
  });
  const devToolsBtn = button({
    label: t('AI developer tools'),
    icon: 'sliders',
    title: t('Audit AI developer tools settings and Antigravity authorized models'),
    onClick: () => ctx.navigate('#/gemini-enterprise/dev-tools'),
  });
  const header = pageHeader({
    title: t('Antigravity Controls'),
    desc: t('Per-user model usage, estimated costs, spending caps and access control.'),
    actions: [devToolsBtn, policyBtn, dryBtn, runBtn],
  });
  const body = h('div', { class: 'stack-lg' });
  mount(ctx.root, header, body);
  mount(body, pageSkeleton(4, 2));

  try {
    const freshParams = nextStatusFresh ? { refresh: '1', fresh: '1' } : null;
    nextStatusFresh = false;
    const res = await api.get('/api/v1/governance/antigravity/status', freshParams, { signal: ctx.signal });
    status = res.data;
    if (ctx.signal.aborted) return null;
    mount(body);
    const notice = warningsNotice(res.meta && res.meta.warnings);
    if (notice) body.append(notice);
  } catch (err) {
    if (isAbort(err) || ctx.signal.aborted) return null;
    mount(body, card({ body: errorState(err, { onRetry: () => ctx.rerender() }) }));
    return null;
  }

  const planGates = Array.isArray(status.gates) && status.gates.length ? status.gates : ((status.plan && status.plan.gates) || []);
  const gateFailed = planGates.some((g) => g && (g.status === 'fail' || g.status === 'failed'));
  if (admin && status.plan && (status.plan.aborted || gateFailed)) {
    runBtn.disabled = true;
    runBtn.title = t('A safety gate failed. Resolve it before running enforcement.');
  }
  renderStatus(ctx, body, status, hooks);
  return null;
}

/* ------------------------------------------------------------------ text helpers */

function ccyOf(policy) {
  return (policy && policy.currency) || 'USD';
}

function periodLabel(policy) {
  if (policy.period === 'all') return t('Last 90 days');
  const label = policy.period === 'custom'
    ? t('Every {days} days', { days: fmt.int(isNum(policy.cycleDays) && policy.cycleDays >= 1 ? policy.cycleDays : 30) })
    : t((PERIODS.find((p) => p[0] === policy.period) || [null, policy.period || DASH])[1]);
  return `${label} \u00b7 ${policy.window === 'rolling' ? t('Rolling') : t('Calendar')}`;
}

const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

function resetText(policy) {
  if (policy.period === 'wtu_cycle') {
    const next = policy.nextReset ? fmt.dateTime(policy.nextReset) : '';
    return next
      ? t('Resets together with the Gemini Enterprise weekly quota (next: {time})', { time: next })
      : t('Resets together with the Gemini Enterprise weekly quota');
  }
  if (policy.period === 'all' || policy.window === 'rolling') return t('Rolling window: usage leaves the window continuously');
  const tz = policy.resetTimezone || 'UTC';
  const time = policy.resetTime || '00:00';
  if (policy.period === 'daily') return t('Resets every day at {time} ({tz})', { time, tz });
  if (policy.period === 'weekly') return t('Resets every {day} at {time} ({tz})', { day: t(WEEKDAYS[policy.resetWeekday || 0] || 'Monday'), time, tz });
  if (policy.period === 'custom') {
    const days = fmt.int(isNum(policy.cycleDays) && policy.cycleDays >= 1 ? policy.cycleDays : 30);
    const start = policy.cycleStart && policy.cycleStart !== '1970-01-01' ? policy.cycleStart : '';
    return start
      ? t('Resets every {days} days from {start} at {time} ({tz})', { days, start, time, tz })
      : t('Resets every {days} days at {time} ({tz})', { days, time, tz });
  }
  const day = isNum(policy.resetDay) && policy.resetDay >= 1 && policy.resetDay <= 31 ? policy.resetDay : 1;
  if (day === 1) return t('Resets on the 1st of every month at {time} ({tz})', { time, tz });
  if (day >= 29) return t('Resets on day {day} of every month (last day in shorter months) at {time} ({tz})', { day: fmt.int(day), time, tz });
  return t('Resets on day {day} of every month at {time} ({tz})', { day: fmt.int(day), time, tz });
}

function enforcementRunNote(run) {
  if (!run) return null;
  if (run.started && run.via === 'job') return t('Enforcement job started to apply the change. The status updates in about a minute.');
  if (run.started && run.via === 'run' && (run.suspended || run.restored)) {
    return t('Applied immediately: {s} suspended \u00b7 {r} restored.', { s: fmt.int(run.suspended), r: fmt.int(run.restored) });
  }
  if (run.error) return t('Saved, but immediate enforcement could not start; the next scheduled run applies it.');
  return null;
}

/** Formats immediate reconciliation feedback from Caps API v1.5+ (`reconciliation`) with legacy `run` fallback. */
function reconciliationNote(rec, run) {
  const base = enforcementRunNote(run);
  if (!rec || typeof rec !== 'object') return base;
  if (rec.error) {
    return t('Saved, but immediate reconciliation reported a notice: {err}', { err: serverText(rec.error) });
  }
  const countOf = (v) => (Array.isArray(v) ? v.length : (isNum(v) ? v : 0));
  const plan = rec.plan && typeof rec.plan === 'object' ? rec.plan : null;
  const susp = countOf(rec.suspended) || countOf(rec.blocked) || countOf(plan && plan.suspend) || countOf(plan && plan.block);
  const rest = countOf(rec.restored) || countOf(rec.unblocked) || countOf(plan && plan.restore);
  if (susp > 0 || rest > 0) {
    return t('Reconciled immediately: {s} suspended \u00b7 {r} restored.', { s: fmt.int(susp), r: fmt.int(rest) });
  }
  const doneStatuses = new Set(['applied', 'triggered', 'success', 'job_started']);
  if (
    rec.applied
    || rec.executed
    || rec.triggered
    || rec.enforced
    || rec.reconciled
    || doneStatuses.has(rec.status)
    || doneStatuses.has(rec.result)
  ) {
    return base || t('Reconciliation triggered immediately in the Caps API.');
  }
  return base;
}

/** Known workspace project IDs for multi-project cap/block pickers. */
function knownWorkspaceProjects() {
  const ws = (store.boot && store.boot.workspace) || {};
  const list = Array.isArray(ws.projects) ? ws.projects : [];
  const details = Array.isArray(ws.projectDetails) ? ws.projectDetails.map((p) => p && p.id) : [];
  return [...new Set([ws.projectId, ...list, ...details].filter(Boolean))];
}

/** Reusable per-project cap overrides editor (`{ projectId: { costCap, tokenCap, requestCap } }`). */
function projectCapsEditor(initialCaps, ccy) {
  const rows = [];
  const listId = `agy-proj-caps-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const known = [...new Set([...knownWorkspaceProjects(), ...Object.keys(initialCaps || {})])].sort();
  const datalist = h('datalist', { id: listId }, known.map((pid) => h('option', { value: pid })));
  const head = h('div', { class: ['agy-proj-cap-row', 'agy-proj-cap-head'], 'aria-hidden': 'true' },
    h('span', null, t('Project ID')),
    h('span', null, t('Cost ({ccy})', { ccy })),
    h('span', null, t('Tokens')),
    h('span', null, t('Requests')),
    h('span'));
  const rowsHost = h('div', { class: 'agy-proj-cap-rows' });
  const empty = h('div', { class: 'price-empty' }, t('No per-project overrides. All managed projects use the cap above.'));
  const sync = () => {
    head.hidden = rows.length === 0;
    empty.hidden = rows.length > 0;
  };
  const addRow = (pid = '', caps = {}) => {
    const pIn = textInput({ value: pid, mono: true, placeholder: t('Project ID'), attrs: { list: listId, autocomplete: 'off', spellcheck: 'false', 'aria-label': t('Project ID') } });
    const cIn = textInput({ value: isNum(caps.costCap) ? String(caps.costCap) : '', type: 'number', placeholder: t('Inherit'), attrs: { min: 0, step: 'any', 'aria-label': t('Cost cap') } });
    const tIn = textInput({ value: isNum(caps.tokenCap) ? String(caps.tokenCap) : '', type: 'number', placeholder: t('Inherit'), attrs: { min: 0, step: 1000, 'aria-label': t('Token cap') } });
    const rIn = textInput({ value: isNum(caps.requestCap) ? String(caps.requestCap) : '', type: 'number', placeholder: t('Inherit'), attrs: { min: 0, step: 10, 'aria-label': t('Request cap') } });
    // What this editor does not show (the action at the cap, amounts per service) is sent back as it was stored.
    const item = { pIn, cIn, tIn, rIn, pid, kept: { ...(caps.onLimit ? { onLimit: caps.onLimit } : {}), ...(caps.serviceCaps ? { serviceCaps: caps.serviceCaps } : {}) } };
    const rmBtn = button({
      icon: 'trash', variant: 'ghost', size: 'sm', title: t('Remove'),
      onClick: () => {
        const idx = rows.indexOf(item);
        if (idx >= 0) rows.splice(idx, 1);
        item.el.remove();
        sync();
      },
    });
    item.el = h('div', { class: 'agy-proj-cap-row' }, pIn, cIn, tIn, rIn, rmBtn);
    [pIn, cIn, tIn, rIn].forEach((el) => el.addEventListener('input', () => el.removeAttribute('aria-invalid')));
    rows.push(item);
    rowsHost.append(item.el);
    sync();
    return item;
  };
  if (initialCaps && typeof initialCaps === 'object') {
    Object.entries(initialCaps).forEach(([pid, cfg]) => {
      if (pid && cfg && typeof cfg === 'object') addRow(pid, cfg);
    });
  }
  sync();
  const addBtn = button({
    label: t('Add project override'), icon: 'plus', size: 'sm',
    onClick: () => addRow().pIn.focus(),
  });
  const el = h('div', { class: 'stack-sm' },
    h('div', { class: 'row between wrap' },
      h('span', { class: 'cell-sub' }, t('Optional per-project limits that override the cap for specific GCP projects.')),
      addBtn),
    head, rowsHost, empty, datalist);
  const read = () => {
    const out = {};
    for (const r of rows) {
      const pid = r.pIn.value.trim().toLowerCase();
      const cVal = numberOrNull(r.cIn, false);
      const tVal = numberOrNull(r.tIn, true);
      const rVal = numberOrNull(r.rIn, true);
      if (!pid && cVal === null && tVal === null && rVal === null) continue;
      if (!pid) {
        r.pIn.setAttribute('aria-invalid', 'true');
        r.pIn.focus();
        return { error: t('Enter a project ID for every per-project cap override.') };
      }
      if (Number.isNaN(cVal) || Number.isNaN(tVal) || Number.isNaN(rVal)) {
        return { error: t('Per-project caps must be numbers of zero or more.') };
      }
      const kept = pid === r.pid ? r.kept : {};
      if (cVal === null && tVal === null && rVal === null && !kept.serviceCaps) {
        r.cIn.setAttribute('aria-invalid', 'true');
        r.cIn.focus();
        return { error: t('Set at least one limit (cost, token or request) for project {p}.', { p: pid }) };
      }
      const cfg = { ...kept };
      if (cVal !== null) cfg.costCap = cVal;
      if (tVal !== null) cfg.tokenCap = tVal;
      if (rVal !== null) cfg.requestCap = rVal;
      out[pid] = cfg;
    }
    return { value: Object.keys(out).length ? out : null };
  };
  return { el, read, count: () => rows.length };
}

function parseProjectList(raw) {
  const list = String(raw || '').split(/[\s,;]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
  return [...new Set(list)];
}

function scheduleAbortable(signal, ms, fn) {
  if (signal && signal.aborted) return null;
  const onAbort = () => clearTimeout(id);
  const id = setTimeout(() => {
    if (signal && typeof signal.removeEventListener === 'function') signal.removeEventListener('abort', onAbort);
    if (signal && signal.aborted) return;
    fn();
  }, ms);
  if (signal && typeof signal.addEventListener === 'function') signal.addEventListener('abort', onAbort, { once: true });
  return id;
}

function scheduleJobRefresh(ctx, run) {
  if (!run || !run.started || run.via !== 'job') return;
  [30000, 75000].forEach((ms) => {
    scheduleAbortable(ctx && ctx.signal, ms, () => {
      if (window.location.hash.startsWith('#/antigravity') && !document.querySelector('dialog[open]')) ctx.rerender();
    });
  });
}

// Real-time and scheduled enforcement run in the Caps API (its usage-event pipeline and scheduler), never here.
function realtimeSub() {
  return t('Real-time and scheduled enforcement run in the Caps API.');
}

/** Weekly per-person cap that keeps everyone inside the Antigravity credit pool: the monthly credit per licensed
 * user (Gemini Enterprise Standard USD 10, Plus USD 15) divided by 4, the pool Google enforces every 7 days. */
function weeklyCreditUsd(policy) {
  const monthly = isNum(policy.creditPerUserMonth) && policy.creditPerUserMonth > 0 ? policy.creditPerUserMonth : 10;
  return Math.round((monthly / 4) * 100) / 100;
}

function capsText(policy) {
  const ccy = ccyOf(policy);
  return [
    t('Tokens {v}', { v: policy.tokenCap ? fmt.compact(policy.tokenCap) : t('off') }),
    t('Requests {v}', { v: policy.requestCap ? fmt.int(policy.requestCap) : t('off') }),
    t('Cost {v}', { v: policy.costCap ? fmt.currency(policy.costCap, ccy) : t('off') }),
  ].join(' \u00b7 ');
}

function windowText(policy) {
  if (!policy.windowStart) return DASH;
  // Unify timestamp display to the workspace time zone across Antigravity, Users, and dialogs (QA WS1-14).
  return `${fmt.dateTime(policy.windowStart)} \u2013 ${fmt.dateTime(policy.windowEnd)}`;
}

const BLOCK_SERVICE_LABELS = {
  antigravity: 'Antigravity',
  gemini_platform: 'Gemini Platform',
  gemini_enterprise: 'Gemini Enterprise',
};

/** Human-readable label for the services affected by a suspend/restore action (QA WS1-12). */
function blockedAccessLabel(policy) {
  const list = Array.isArray(policy && policy.defaultBlockServices)
    ? policy.defaultBlockServices.filter(Boolean)
    : [];
  if (list.length > 1) {
    const names = list.map((s) => BLOCK_SERVICE_LABELS[s] || s).join(', ');
    return t('AI service access ({services})', { services: names });
  }
  if (list.length === 1 && list[0] !== 'antigravity') {
    return t('AI service access ({services})', { services: BLOCK_SERVICE_LABELS[list[0]] || list[0] });
  }
  return t('Antigravity access');
}

function money(v, ccy) {
  if (!isNum(v)) return DASH;
  return fmt.currency(v, ccy, { precise: true });
}

/** Credit caps: weekly free credit (Gemini models) + monthly paid budget per person, in USD. */
function isCredit(policy) {
  return Boolean(policy) && policy.capModel === 'credit_budget';
}

function usd(v) {
  return money(v, 'USD');
}

/** A paid budget: null = no limit, 0 = credits only. */
function budgetText(b) {
  if (!isNum(b)) return t('No limit');
  return b === 0 ? t('Credits only') : usd(b);
}

function creditWeekCell(c) {
  if (!c) return h('span', { class: 'text-muted' }, DASH);
  const ratio = c.creditWeek > 0 ? c.freeUsedWeek / c.creditWeek : 0;
  return h('div', { class: 'cell-stack' },
    h('div', { class: 'share-cell' }, progress(Math.min(1, ratio), ratio >= 1 ? 'warning' : 'success'),
      h('span', null, `${usd(c.freeUsedWeek)} / ${usd(c.creditWeek)}`)),
    h('span', { class: 'cell-sub' }, t('{v} left', { v: usd(c.freeLeftWeek) })));
}

function paidMonthCell(c) {
  if (!c) return h('span', { class: 'text-muted' }, DASH);
  const b = c.budget;
  let ratio = 0;
  if (isNum(b) && b > 0) ratio = c.paidMonth / b;
  else if (b === 0 && c.paidMonth > 0) ratio = 1;
  const tone = ratio >= 1 ? 'danger' : ratio >= 0.8 ? 'warning' : 'success';
  return h('div', { class: 'cell-stack' },
    h('div', { class: 'share-cell' }, isNum(b) ? progress(Math.min(1, ratio), tone) : null,
      h('span', { class: c.budgetUsedUp ? 'fw-600 text-danger' : 'fw-600' }, usd(c.paidMonth))),
    h('span', { class: 'cell-sub' }, isNum(b) ? t('of {cap}', { cap: budgetText(b) }) : t('No limit')));
}

function weeklyCapsText(policy) {
  return [
    t('Tokens {v}', { v: policy.tokenCap ? fmt.compact(policy.tokenCap) : t('off') }),
    t('Requests {v}', { v: policy.requestCap ? fmt.int(policy.requestCap) : t('off') }),
  ].join(' \u00b7 ');
}

function costBasis(pricing) {
  if (!pricing || !pricing.configured) return pricing && pricing.source === 'manual' ? t('Token prices not entered') : t('No token prices found');
  if (pricing.source === 'caps_api') return t('Estimated with Caps API official SKU / contract prices');
  if (pricing.source === 'manual') return t('Estimated with entered prices');
  const c = pricing.counts || {};
  if (c.billing && c.catalog) return t('Estimated with billed prices and the Google price list');
  return c.billing ? t('Estimated with billed prices') : t('Estimated with the Google price list');
}

function reasonBadges(reasons) {
  if (!reasons || !reasons.length) return h('span', { class: 'text-muted' }, DASH);
  const tone = (r) => (r === 'cost' || r === 'budget' ? 'warning' : r === 'credit' ? 'info' : 'danger');
  return h('div', { class: 'chips' }, reasons.map((r) => badge(t(REASON_LABELS[r] || r), tone(r), { size: 'sm' })));
}

/** "google.longrunning.Operations.GetOperation" -> "Get Operation" (full name stays in the tooltip). */
function apiMethodLabel(method) {
  const raw = String(method || '').trim();
  if (!raw) return DASH;
  const last = raw.split(/[./]/).filter(Boolean).pop() || raw;
  return last
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .replace(/\bIam\b/g, 'IAM');
}

function capUsageCell(ratio) {
  if (!isNum(ratio)) return h('span', { class: 'text-muted' }, DASH);
  const tone = ratio >= 1 ? 'danger' : ratio >= 0.8 ? 'warning' : 'success';
  return h('div', { class: 'share-cell' }, progress(Math.min(1, ratio), tone), h('span', { class: ratio >= 1 ? 'text-danger fw-600' : '' }, fmt.pct(ratio, 0)));
}

function capValue(value, cap, format) {
  return h('div', { class: 'cell-stack' },
    h('span', { class: 'fw-600' }, isNum(value) ? format(value) : DASH),
    isNum(cap) && cap > 0 ? h('span', { class: 'cell-sub' }, t('of {cap}', { cap: format(cap) })) : null);
}

/** The kind of rule only; where it matters the end is shown next to it (Expires column) or by ruleTag. */
function ruleTypeBadge(rule) {
  if (!rule) return h('span', { class: 'text-muted' }, DASH);
  if (rule.type === 'block') return badge(t('Always block'), 'danger', { size: 'sm' });
  if (rule.type === 'limit') return badge(t('Individual cap'), 'accent', { size: 'sm' });
  return badge(rule.until ? t('Allow') : t('Always allow'), 'success', { size: 'sm' });
}

/** When an "allow" decision made now ends: the end of the current cap period (the next reset, or one rolling window). */
function allowEndOf(policy) {
  return (policy && (policy.periodEnd || policy.nextReset)) || null;
}

function ruleDetail(rule, ccy) {
  if (rule.type === 'limit') {
    const parts = [];
    if (isNum(rule.tokenCap)) parts.push(t('Tokens {v}', { v: fmt.compact(rule.tokenCap) }));
    if (isNum(rule.requestCap)) parts.push(t('Requests {v}', { v: fmt.int(rule.requestCap) }));
    if (isNum(rule.costCap)) parts.push(t('Cost {v}', { v: fmt.currency(rule.costCap, ccy) }));
    if (isNum(rule.paidBudget)) parts.push(t('Paid budget {v}', { v: budgetText(rule.paidBudget) }));
    if (isNum(rule.creditMonth)) parts.push(t('Credit {v} a month', { v: usd(rule.creditMonth) }));
    return parts.join(' \u00b7 ');
  }
  if (rule.type === 'block') return t('Access removed until the rule is deleted');
  return t('Not suspended for going over the cap');
}

/* ------------------------------------------------------------------ page */

function gateTone(s) {
  return s === 'pass' ? 'pass' : s === 'warn' ? 'warn' : 'fail';
}

/** Safety gates; with the IAM deny policy method, G1 is about the deny policies at every attachment point. */
function gateList(gates, backend) {
  return h('div', { class: 'gate-list' }, (gates || []).map((g) => {
    const key = g.id === 'G1_POLICY_READABLE' && backend === 'iam_deny' ? 'G1_DENY_POLICY_READABLE' : g.id;
    const txt = GATE_TEXT[key] || [g.id, ''];
    const tone = gateTone(g.status);
    return h('div', { class: ['gate', tone] },
      h('span', { class: 'gate-icon' }, icon(tone === 'pass' ? 'check' : tone === 'warn' ? 'alert-triangle' : 'x', { size: 15 })),
      h('div', { class: 'cell-stack' },
        h('div', { class: 'row' }, h('span', { class: 'gate-id', title: g.id }, String(g.id || '').split('_')[0]), h('span', { class: 'fw-600' }, t(txt[0]))),
        h('div', { class: 'gate-detail' }, g.detail ? serverText(g.detail) : t(txt[1]))),
      statusBadge(g.status, { size: 'sm' }));
  }));
}

const PIPE_OPEN_KEY = 'cp.ag.pipeOpen';
const DISMISSED_COV_KEY = 'cp.ag.dismissedCov';

function readStorage(key) {
  try {
    return window.localStorage ? window.localStorage.getItem(key) : null;
  } catch (e) {
    return null;
  }
}

function writeStorage(key, val) {
  try {
    if (!window.localStorage) return;
    if (val === null || val === undefined) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, String(val));
  } catch (e) { /* storage unavailable */ }
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** Crisp inline start ~ end date picker bar with validation for custom range queries. */
function createDateRangeControls({ start, end, onApply }) {
  const maxDate = today();
  const startIn = h('input', {
    type: 'date',
    class: 'ag-date-input',
    value: start || addDays(maxDate, -29),
    max: maxDate,
    'aria-label': t('Start date'),
  });
  const endIn = h('input', {
    type: 'date',
    class: 'ag-date-input',
    value: end || maxDate,
    max: maxDate,
    'aria-label': t('End date'),
  });
  const submit = () => {
    const sVal = String(startIn.value || '').trim();
    const eVal = String(endIn.value || '').trim();
    if (!ISO_DATE_RE.test(sVal) || !ISO_DATE_RE.test(eVal)) {
      toast({ title: t('Invalid date range'), text: t('Select both start and end dates.'), tone: 'warning' });
      return;
    }
    if (sVal > eVal) {
      toast({ title: t('Invalid date range'), text: t('Start date must be on or before end date.'), tone: 'warning' });
      return;
    }
    if (eVal > maxDate) {
      toast({ title: t('Invalid date range'), text: t('End date cannot be in the future.'), tone: 'warning' });
      return;
    }
    if (diffDays(sVal, eVal) > 366) {
      toast({ title: t('Invalid date range'), text: t('Custom range can cover at most 366 days.'), tone: 'warning' });
      return;
    }
    if (onApply) onApply(sVal, eVal);
  };
  [startIn, endIn].forEach((inp) => inp.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); submit(); }
  }));
  const applyBtn = button({
    label: t('Query'),
    icon: 'search',
    size: 'xs',
    variant: 'primary',
    onClick: submit,
  });
  const el = h('div', { class: 'ag-date-bar', role: 'group', 'aria-label': t('Custom date range') },
    startIn,
    h('span', { class: 'ag-date-sep', 'aria-hidden': 'true' }, '~'),
    endIn,
    applyBtn);
  el.setValues = (sVal, eVal) => {
    if (sVal) startIn.value = sVal;
    if (eVal) endIn.value = eVal;
  };
  el.getValues = () => ({ start: String(startIn.value || '').trim(), end: String(endIn.value || '').trim() });
  el.focusStart = () => startIn.focus();
  return el;
}

function userProjectIds(u) {
  const out = new Set();
  if (Array.isArray(u && u.projects)) {
    u.projects.forEach((p) => {
      const id = typeof p === 'string' ? p : (p && (p.project || p.projectId || p.id));
      if (id) out.add(String(id).trim().toLowerCase());
    });
  }
  if (Array.isArray(u && u.assignedProjects)) {
    u.assignedProjects.forEach((p) => {
      if (p) out.add(String(p).trim().toLowerCase());
    });
  }
  return [...out];
}

/** What the service account actions need from the page. */
function accountOptions(ctx, s, u) {
  return { currency: ccyOf(s.policy || {}), projects: userProjectIds(u), onSaved: () => rerenderFresh(ctx) };
}

function capScopeLabel(scope) {
  return scope === 'per_project' ? t('Per project separately') : t('Total across all managed projects');
}

function compactControlBar(ctx, s) {
  const admin = isAdmin();
  const policy = s.policy || {};
  const enforcement = s.enforcement || {};
  const cov = s.projectCoverage || null;
  const rt = enforcement.realtime || {};
  const mode = policy.enforcementMode || 'manual';
  const credit = isCredit(policy);
  const ccy = ccyOf(policy);
  const last = enforcement.lastRun;
  const control = segmented([
    { value: 'manual', label: t('Manual review'), title: t('Over-cap users wait for an administrator decision. Caps set to Block still suspend automatically.') },
    {
      value: 'auto',
      label: t('Automatic suspension'),
      title: rt.configured
        ? t('Over-cap users are suspended as soon as a usage log arrives (IAM takes a few minutes to apply)')
        : t('Over-cap users are suspended by every enforcement run'),
    },
  ], mode, (v) => {
    if (!requireAdmin(t('Enforcement mode'))) { ctx.rerender(); return; }
    setMode(ctx, v, rt.configured);
  }, { label: t('Enforcement mode') });

  const openQuickEdit = () => {
    if (!requireAdmin(t('Edit policy'))) return;
    editPolicy(ctx, policy);
  };

  const fact = ({ iconName, tone = 'accent', label, value, title = null, editable = false }) => {
    const tag = editable && admin ? 'button' : 'div';
    const attrs = {
      class: ['agy-control-fact', 'ag-ctrl-tile', `tone-${tone}`, editable && admin ? 'is-editable' : ''],
      title: editable && admin ? `${title ? `${title} · ` : ''}${t('Click to edit policy')}` : title,
    };
    if (tag === 'button') {
      attrs.type = 'button';
      attrs.onclick = openQuickEdit;
    }
    return h(tag, attrs,
      h('span', { class: 'ag-ctrl-ico', 'aria-hidden': 'true' }, icon(iconName, { size: 14 })),
      h('span', { class: 'ag-ctrl-copy' },
        h('span', { class: ['agy-control-fact-label', 'ag-ctrl-label'] }, label),
        h('span', { class: ['agy-control-fact-value', 'ag-ctrl-value'] }, value)),
      editable && admin ? h('span', { class: 'ag-ctrl-edit-cue', 'aria-hidden': 'true' }, icon('edit', { size: 11 })) : null);
  };

  const noFixedCap = !credit && !policy.tokenCap && !policy.requestCap && !policy.costCap;
  const capSummary = credit
    ? t('{w}/wk free \u00b7 {b}/mo paid', { w: usd(policy.creditPerWeek), b: budgetText(policy.paidBudgetMonth) })
    : (noFixedCap ? t('No limit (default)') : capsText(policy));
  const periodValue = capPeriodText(policy) || DASH;
  const periodTitle = policy.nextReset ? `${resetText(policy)} \u00b7 ${fmt.relative(policy.nextReset)}` : resetText(policy);
  const scopeRaw = policy.capScope || (cov && cov.capScope) || 'total';
  let scopeValue = scopeRaw === 'per_project' ? t('Per project') : t('Total (all projects)');
  if (scopeRaw === 'total' && cov && isNum(cov.coveredCount) && cov.coveredCount > 1) {
    scopeValue = t('Total ({n} projects)', { n: fmt.int(cov.coveredCount) });
  }
  const scopeTitle = cov && isNum(cov.totalProjects) && cov.totalProjects > 0
    ? t('{scope} \u00b7 {covered} of {total} workspace projects covered by Caps API', {
      scope: capScopeLabel(scopeRaw),
      covered: fmt.int(cov.coveredCount || 0),
      total: fmt.int(cov.totalProjects),
    })
    : capScopeLabel(scopeRaw);
  const methodValue = rt.configured && mode === 'auto'
    ? `${backendLabel(backendOf(s))} \u00b7 ${t('Real-time')}`
    : backendLabel(backendOf(s));
  const methodTitle = rt.configured ? `${backendSub(backendOf(s)) || ''} ${realtimeSub(rt)}`.trim() : backendSub(backendOf(s));
  const lastRunText = last ? `${fmt.relative(last.at)} \u00b7 ${t(statusLabel(last.result))}` : t('Not run yet');
  const lastTone = !last ? 'neutral' : (last.result === 'failed' || last.result === 'aborted' ? 'danger' : (last.result === 'partial' ? 'warn' : 'emerald'));
  const quotaModeValue = policy.excludeIncludedQuota ? t('Exempt ({zero})', { zero: fmt.currency(0, ccy) }) : t('Bill all usage');
  const quotaModeTitle = policy.excludeIncludedQuota
    ? t('Overage-only mode: Regular Quota tokens are waived ({zero}); only Overage counts toward cost caps.', { zero: fmt.currency(0, ccy) })
    : t('Bill-all mode (default): both Regular Quota and Overage tokens are billed at list price and counted toward cost caps.');

  return h('section', { class: ['agy-control-bar', 'ag-ctrl-bar', mode === 'auto' ? 'is-auto' : 'is-manual'], 'aria-label': t('Cap policy') },
    h('span', { class: 'ag-ctrl-accent', 'aria-hidden': 'true' }),
    h('div', { class: ['agy-control-facts', 'ag-ctrl-grid'] },
      fact({ iconName: 'gauge', tone: 'accent', label: t('Cap policy'), value: capSummary, title: credit ? resetText(policy) : `${periodLabel(policy)} \u00b7 ${resetText(policy)}`, editable: true }),
      fact({ iconName: 'calendar', tone: 'cyan', label: t('Cap period'), value: periodValue, title: periodTitle, editable: true }),
      !credit ? fact({ iconName: 'layers', tone: 'violet', label: t('Regular quota'), value: quotaModeValue, title: quotaModeTitle, editable: true }) : null,
      fact({ iconName: 'box', tone: 'violet', label: t('Capped services'), value: serviceNames(policy.meteredServices || ['antigravity']), title: t('Usage of these services counts toward the caps, and these services are denied when a cap is reached.'), editable: true }),
      fact({ iconName: 'globe', tone: 'info', label: t('Project scope'), value: scopeValue, title: scopeTitle, editable: true }),
      fact({ iconName: 'shield', tone: 'emerald', label: t('Enforcement method'), value: methodValue, title: methodTitle }),
      fact({ iconName: 'clock', tone: lastTone, label: t('Last run'), value: lastRunText, title: last ? runSummary(last) : null })),
    h('div', { class: ['ag-mode-switch', mode === 'auto' ? 'is-auto' : 'is-manual'] }, control));
}

/** "Restoring access (up to ~5 min)" with the expected time from Caps restore_propagation as its tooltip. */
function restoringBadge(rp, tz) {
  const when = rp && (rp.expectedEffectiveBy || rp.maxEffectiveBy);
  return badge(t('Restoring access (up to ~5 min)'), 'info', {
    size: 'sm', dot: true,
    title: when ? t('Access is expected back by {time}', { time: fmt.dateTimeDay(when, tz) }) : t('IAM is removing the deny entry; access returns within about 5 minutes.'),
  });
}

function userStatusCell(u, ctx, s) {
  const tz = getTimezone();
  const b = statusBadge(u.state, { size: 'sm' });
  if (u.reason) b.title = reasonLabel(u.reason);
  else if (u.restoreAt) b.title = t('Restored at {time}', { time: fmt.dateTimeDay(u.restoreAt, tz) });
  const planned = u.plannedAction && u.plannedAction !== 'none' ? statusBadge(u.plannedAction, { size: 'sm' }) : null;
  const canRevoke = Boolean(ctx && u.exception && u.exception.type === 'allow');
  const groupBlock = u.blockSource && String(u.blockSource).startsWith('group:')
    ? badge(t('Group block'), 'danger', { size: 'sm', title: u.blockSource })
    : null;
  // The block was lifted but IAM is still removing the deny entry (Caps "restoring"): say access returns within
  // minutes instead of showing a plain "allowed" while the person still gets 403 (QA WS3-13 / WS1-13).
  const restoring = u.enforcementStatus === 'restoring' ? restoringBadge(u.restorePropagation, tz) : null;
  const alerted = isAccount(u) && u.overCap && u.onLimit === 'notify'
    ? badge(t('Over cap, alert only'), 'warning', { size: 'sm', title: t('The application keeps running. Choose Block in the cap of this account to stop it at the cap.') }) : null;
  const pendingSvcs = (u.unappliedServices || []).length
    ? badge(t('Not denied yet: {services}', { services: serviceNames(u.unappliedServices) }), 'info', { size: 'sm' }) : null;
  return h('div', { class: 'status-cell' },
    h('div', { class: 'status-cell-row' }, b, planned, groupBlock, restoring, alerted, pendingSvcs),
    u.exception ? ruleTag(u.exception, {
      email: u.email,
      onRevoke: canRevoke ? () => removeException(ctx, s, { ...u.exception, email: u.email }) : null,
    }) : null,
    u.restoreAt ? h('span', { class: 'cell-sub' }, t('Back {time}', { time: fmt.dateTimeDay(u.restoreAt, tz) })) : null);
}

/* Automatic re-read of the page after the Caps API was slow or unreachable (ms). */
const CAPS_RETRY_MS = 30000;

/**
 * The one banner shown when Antigravity usage could not be read. A slow or unreachable Caps API is a transient
 * outage (retried automatically); only the other reasons point at missing read permissions.
 */
function usageUnavailableBanner(ctx, reason) {
  if (reason === 'caps_api_timeout' || reason === 'caps_api_unavailable') {
    const timer = setTimeout(() => {
      if (ctx.signal && ctx.signal.aborted) return;
      if (window.location.hash.startsWith('#/antigravity') && !document.querySelector('dialog[open]')) ctx.rerender();
    }, CAPS_RETRY_MS);
    if (ctx.signal) ctx.signal.addEventListener('abort', () => clearTimeout(timer), { once: true });
    return banner({
      tone: 'warning',
      title: reason === 'caps_api_timeout' ? t('Caps API is responding slowly') : t('Caps API is temporarily unreachable'),
      text: t('Usage and caps could not be read from the Caps API just now. This page retries automatically in {n} seconds; permissions do not need to change.', { n: Math.round(CAPS_RETRY_MS / 1000) }),
      actions: button({ label: t('Retry now'), icon: 'refresh', size: 'sm', onClick: () => ctx.rerender() }),
    });
  }
  if (reason === 'caps_api_permission') {
    return banner({ tone: 'warning', title: t('Antigravity usage could not be read'), text: t('The Caps API refused the request (unauthenticated or forbidden). Check the Caps API key and the IAM roles of the runtime service account in Settings.') });
  }
  return banner({ tone: 'warning', title: t('Antigravity usage could not be read'), text: t('The inference log query failed. Grant the service identity roles/logging.viewer (or read access to the BigQuery sink table) and check the data source notices above.') });
}

const LICENSE_TIER_LABELS = {
  SUBSCRIPTION_TIER_SEARCH_AND_ASSISTANT: 'Search + Assistant',
  SUBSCRIPTION_TIER_SEARCH: 'Search',
  SUBSCRIPTION_TIER_ENTERPRISE: 'Enterprise',
  SUBSCRIPTION_TIER_ENTERPRISE_PLUS: 'Enterprise Plus',
  SUBSCRIPTION_TIER_STANDARD: 'Standard',
};

function licenseTierLabel(tier) {
  const raw = String(tier || '').trim();
  if (!raw) return '';
  if (LICENSE_TIER_LABELS[raw]) return LICENSE_TIER_LABELS[raw];
  return raw.replace(/^SUBSCRIPTION_TIER_/, '').toLowerCase().split('_')
    .map((w) => (w === 'and' ? '+' : w.charAt(0).toUpperCase() + w.slice(1))).join(' ');
}

function userRichCell(u) {
  const tags = identityBadges(u);
  if (u.hasUsage === false) {
    tags.push(h('span', { class: ['agy-user-tag', 'unused'], title: t('Eligible user with no Antigravity usage in the current cap period') }, t('Unused')));
  }
  if (u.licensed) {
    const tier = licenseTierLabel(u.tier);
    tags.push(h('span', { class: ['agy-user-tag', 'licensed'], title: u.tier ? `${t('Assigned Gemini Enterprise license')} \u00b7 ${u.tier}` : t('Assigned Gemini Enterprise license') },
      tier ? `GE \u00b7 ${tier}` : t('Licensed')));
  }
  const projCount = Array.isArray(u.projects) && u.projects.length > 1
    ? u.projects.length
    : (Array.isArray(u.assignedProjects) && u.assignedProjects.length > 1 ? u.assignedProjects.length : 0);
  if (u.multiProject || projCount > 1) {
    const pNames = Array.isArray(u.projects) && u.projects.length
      ? u.projects.map((p) => (typeof p === 'string' ? p : p && p.project)).filter(Boolean)
      : (u.assignedProjects || []);
    tags.push(h('span', { class: ['agy-user-tag', 'multiproj'], title: pNames.join(', ') }, t('{n} projects', { n: fmt.int(Math.max(projCount, pNames.length, 2)) })));
  }
  const grps = Array.isArray(u.groups) ? u.groups : [];
  grps.slice(0, 2).forEach((g) => {
    const name = typeof g === 'string' ? g : (g.name || g.id);
    const prio = typeof g === 'object' && isNum(g.priority) ? `#${g.priority}` : '';
    const cls = ['agy-user-tag', 'grp'];
    if (typeof g === 'object' && g.blocked) cls.push('grp-blocked');
    else if (typeof g === 'object' && g.hasRule) cls.push('grp-ruled');
    tags.push(h('span', { class: cls, title: `${name}${prio ? ` (priority ${prio})` : ''}` }, prio ? `${name} ${prio}` : name));
  });
  if (grps.length > 2) {
    const extra = grps.slice(2).map((g) => (typeof g === 'string' ? g : (g.name || g.id))).join(', ');
    tags.push(h('span', { class: ['agy-user-tag', 'grp'], title: extra }, `+${grps.length - 2}`));
  }
  const ouName = orgUnitName(u.orgUnit);
  return h('div', { class: 'agy-user-cell' },
    userCell(u.email, ouName ? t('Org unit: {name}', { name: ouName }) : null),
    tags.length ? h('div', { class: 'agy-user-tags' }, ...tags) : null);
}

function orgUnitName(ou) {
  if (!ou) return '';
  if (typeof ou === 'string') return ou;
  if (typeof ou === 'object') return String(ou.name || ou.id || '');
  return '';
}

function renderStatus(ctx, body, s, hooks) {
  const admin = isAdmin();
  const policy = s.policy || {};
  const pop = s.population || { byState: {} };
  const plan = s.plan || {};
  const totals = s.totals || {};
  const enforcement = s.enforcement || {};
  const cov = s.projectCoverage || null;
  const rt = enforcement.realtime || {};
  const mode = policy.enforcementMode || 'manual';
  const ccy = ccyOf(policy);
  const credit = isCredit(policy);
  const usageUnavailable = s.usageSource === 'unavailable';
  const prereq = s.prerequisites || {};
  const metaLog = prereq.metadataLogging || {};
  const missingMetaLocs = metaLog.missingLocations || [];

  if (plan.aborted) {
    body.append(banner({ tone: 'danger', title: t('Enforcement would abort'), text: abortReasonText(plan.abortReason) || t('A safety gate failed. No IAM changes will be applied until the gate passes.') }));
  } else if (plan.withheldRestores) {
    body.append(banner({ tone: 'warning', title: t('Automatic restores withheld'), text: t('Usage telemetry is degraded (gate G3), so users capped earlier will not be restored automatically in this cycle. Suspensions whose settlement period has ended are still restored.') }));
  }
  if ((plan.deferredBlocks || []).length) {
    body.append(banner({ tone: 'warning', title: t('Suspensions spread over several runs'), text: t('{n} more people are over their limits than the change budget allows in one run ({m} per run). The people furthest over are suspended first and the rest in the next runs, every few minutes. Restores are never limited.', { n: fmt.int(plan.deferredBlocks.length), m: fmt.int(plan.changeBudget) }) }));
  }
  if (cov && Array.isArray(cov.uncovered) && cov.uncovered.length > 0) {
    const covSig = [...cov.uncovered].map((x) => String(x || '').trim().toLowerCase()).filter(Boolean).sort().join(',');
    if (covSig && readStorage(DISMISSED_COV_KEY) !== covSig) {
      const covText = cov.capsScanAllProjects === true
        ? t('Caps API lacks IAM read access on: {projects}. Grant IAM roles or exclude test projects.', { projects: cov.uncovered.join(', ') })
        : t('Caps API is not scanning: {projects}. Connect them or exclude test projects.', { projects: cov.uncovered.join(', ') });
      let covBanner = null;
      const dismissBtn = iconButton('x', {
        title: t('Dismiss until uncovered projects change'),
        size: 14,
        onClick: () => {
          writeStorage(DISMISSED_COV_KEY, covSig);
          if (covBanner) covBanner.remove();
          toast({
            title: t('Notice dismissed'),
            text: t('Manage project coverage anytime in the Policy & operations tab.'),
            tone: 'info',
            timeout: 4200,
          });
        },
      });
      covBanner = banner({
        tone: 'warning',
        title: t('{n} workspace project(s) not covered by Caps API multi-project caps', { n: fmt.int(cov.uncovered.length) }),
        text: covText,
        actions: h('div', { class: 'row nowrap' },
          admin ? button({
            label: t('Connect / Exclude'),
            icon: 'sliders',
            size: 'sm',
            variant: 'primary',
            onClick: () => openCapsOnboardingModal(ctx, {
              projects: cov.uncovered,
              onChanged: () => ctx.rerender(),
            }),
          }) : null,
          dismissBtn),
      });
      body.append(covBanner);
    }
  }
  const totQb = extractQuota(totals);
  if (usageUnavailable) {
    body.append(usageUnavailableBanner(ctx, s.usageUnavailableReason));
  } else if (missingMetaLocs.length) {
    body.append(banner({ tone: 'warning', title: t('Metadata logging is off in an active location'), text: t('AI developer tools is turned on in {missing}, but Metadata logging is off there. Antigravity calls routed to that location (for example global for Gemini 4 and preview models) do not write {log}. Open Gemini Enterprise > Settings > AI developer tools > Compliance, switch the location to each listed region, and turn on Metadata logging.', { missing: formatLocationList(missingMetaLocs), log: prereq.inferenceLog || t('set in Settings') }) }));
  } else if (prereq.telemetryDetected === false) {
    body.append(banner({ tone: 'info', title: t('No Antigravity token usage logs in this project'), text: t('Turn on Metadata logging in Gemini Enterprise > Settings > AI developer tools > Compliance (off by default). From then on every Antigravity call writes {log} with the user and token counts, and usage, cost and caps appear here.', { log: prereq.inferenceLog || t('set in Settings') }) }));
  }
  if (policy.capsUsageSource === 'logging') {
    const note = banner({ tone: 'info', title: t('Usage comes from Cloud Logging only'), text: t('The Caps API is installed without BigQuery. Gemini Enterprise counts are not available, and usage older than the log retention (30 days unless you changed it) cannot be shown.') });
    note.setAttribute('data-testid', 'usage-source-logging');
    body.append(note);
  }
  const outside = externalChangeBanner(enforcement.externalDenyChanges);
  if (outside) body.append(outside);
  if (enforcement.durable === false) {
    body.append(banner({ tone: 'warning', title: t('Exception rules are not stored durably'), text: t('Settings are kept in memory on this deployment, so exception rules and suspension records are lost when the service restarts. Configure a settings bucket (SETTINGS_BUCKET).') }));
  }
  if ((enforcement.scheduler || {}).stale) {
    const lastAt = ((enforcement.scheduler || {}).lastRun || {}).at;
    body.append(banner({ tone: 'danger', title: t('Scheduled enforcement stopped'), text: t('The enforcement schedule last ran {when}. Suspended users are not restored at the period reset until it runs again. Check the Cloud Scheduler job {job} or select Run enforcement now.', { when: lastAt ? fmt.relative(lastAt) : DASH, job: 'ai-control-plane-enforce' }) }));
  }
  if (isNum(totals.suspended) && totals.suspended > 0 && (enforcement.scheduler || {}).configured === false) {
    body.append(banner({ tone: 'warning', title: t('No enforcement schedule'), text: t('{n} users are suspended, but no enforcement schedule is configured. Their access returns only when an enforcement run happens after the settlement period resets. Select Run enforcement now after each reset, or set ENFORCEMENT_SCHEDULE and redeploy.', { n: fmt.int(totals.suspended) }) }));
  }

  const usersList = Array.isArray(s.users) ? s.users : [];
  // Listed next to people, but never part of the people figures of this page.
  const accountsList = Array.isArray(s.serviceAccounts) ? s.serviceAccounts : [];
  const capped = policy.meteredServices || ['antigravity'];
  const onlyAntigravity = capped.length === 1 && capped[0] === 'antigravity';
  const accountsNote = accountsList.length
    ? h('span', { class: 'cell-sub' }, t('Plus {n} service accounts: {v}', { n: fmt.int(accountsList.length), v: fmt.currency(totals.serviceAccountCost || 0, ccy) })) : null;
  const plannedBlocks = (plan.block || []).length;
  const reviewCount = mode === 'manual' ? (isNum(totals.review) ? totals.review : 0) : plannedBlocks;
  const suspendedCount = isNum(totals.suspended) ? totals.suspended : 0;
  const gateIssues = (s.gates || []).filter((g) => g.status && g.status !== 'pass').length;
  const groupsSum = s.groupsSummary || { total: 0, items: [] };

  let tabBar = null;
  const goTab = (id) => { if (tabBar) tabBar.setActive(id); };

  const hasIncSplit = !credit && Boolean(totQb && totQb.hasIncluded);
  let costMetaText = costBasis(policy.pricing);
  if (hasIncSplit) {
    if (totQb.excludeIncludedQuota) {
      const savedVal = isNum(totQb.includedWaivedCost) && totQb.includedWaivedCost > 0 ? totQb.includedWaivedCost : totQb.includedListValue;
      if (totQb.hasOverage) {
        costMetaText = isNum(savedVal) && savedVal > 0
          ? t('Included {tok} (~{saved} saved) \u00b7 Overage {ov}', { tok: fmt.compact(totQb.includedTokens), saved: money(savedVal, ccy), ov: money(totQb.overageCost || 0, ccy) })
          : t('Included {tok} ({zero}) \u00b7 Overage {ov}', { tok: fmt.compact(totQb.includedTokens), zero: fmt.currency(0, ccy), ov: money(totQb.overageCost || 0, ccy) });
      } else {
        costMetaText = isNum(savedVal) && savedVal > 0
          ? t('Regular {tok} ({zero} · ~{v} saved)', { tok: fmt.compact(totQb.includedTokens), zero: fmt.currency(0, ccy), v: money(savedVal, ccy) })
          : t('Regular {tok} ({zero})', { tok: fmt.compact(totQb.includedTokens), zero: fmt.currency(0, ccy) });
      }
    } else if (totQb.hasOverage) {
      costMetaText = isNum(totQb.includedBilledCost) && isNum(totQb.overageCost)
        ? t('Regular {tok} ({inc}) \u00b7 Overage {ovTok} ({ov})', {
          tok: fmt.compact(totQb.includedTokens),
          inc: money(totQb.includedBilledCost, ccy),
          ovTok: fmt.compact(totQb.overageTokens),
          ov: money(totQb.overageCost, ccy),
        })
        : t('Regular {tok} \u00b7 Overage {ovTok}', {
          tok: fmt.compact(totQb.includedTokens),
          ovTok: fmt.compact(totQb.overageTokens),
        });
    } else {
      costMetaText = isNum(totQb.includedBilledCost)
        ? t('Regular {tok} ({v})', { tok: fmt.compact(totQb.includedTokens), v: money(totQb.includedBilledCost, ccy) })
        : t('Regular {tok} \u00b7 billed', { tok: fmt.compact(totQb.includedTokens) });
    }
  }
  const effectiveWaivedMode = hasIncSplit ? totQb.excludeIncludedQuota : Boolean(policy.excludeIncludedQuota);

  const costKpi = credit
    ? kpi({
      label: t('Paid this month'),
      value: isNum(totals.paidMonth) ? usd(totals.paidMonth) : DASH,
      meta: h('span', null, isNum(policy.orgPaidBudgetMonth) ? t('Organization budget {v}', { v: budgetText(policy.orgPaidBudgetMonth) }) : t('Free credit applied {v}', { v: usd(totals.freeMonth) })),
      tip: t('Claude usage and Gemini usage beyond each person\'s weekly free share, priced per token. Google bills the project and applies the credit as a shared pool, so the invoice can be lower than this sum.'),
    })
    : kpi({
      label: onlyAntigravity ? t('Antigravity estimated cost') : t('Estimated cost ({services})', { services: serviceNames(capped) }),
      value: isNum(totals.estimatedCost) ? fmt.currency(totals.estimatedCost, ccy) : DASH,
      meta: hasIncSplit
        ? h('div', { class: 'cell-stack', style: 'width:100%' }, h('span', null, costMetaText), quotaMiniBar(totQb, ccy, { kpi: true }), meteringLine(totals), accountsNote)
        : h('div', { class: 'cell-stack' }, h('span', null, costMetaText), meteringLine(totals), accountsNote),
      tip: effectiveWaivedMode
        ? t('Overage-only mode: seat-included Regular Quota is waived ({zero}) and shown separately. Only billable Overage counts toward cost caps.', { zero: fmt.currency(0, ccy) })
        : t('Bill-all mode (default): both Regular Quota and Overage tokens are billed at list price and counted toward cost caps.'),
    });

  let queueLabel = t('Awaiting review');
  let queueMeta = t('Administrator decision required');
  if (mode === 'auto') {
    queueLabel = rt.configured ? t('Pending auto-suspension') : t('Suspended at next run');
    queueMeta = rt.configured
      ? t('Suspends immediately on usage events (IAM takes a few minutes)')
      : t('Applied by the next enforcement run');
  }

  const popMeta = isNum(pop.active) && isNum(pop.unused)
    ? t('{active} active \u00b7 {unused} unused{lic}', {
      active: fmt.int(pop.active),
      unused: fmt.int(pop.unused),
      lic: isNum(pop.licensed) && pop.licensed > 0 ? ` \u00b7 ${t('{n} licensed', { n: fmt.int(pop.licensed) })}` : '',
    })
    : windowText(policy);

  body.append(h('div', { class: 'kpi-grid' },
    kpi({
      label: credit ? t('People this month') : t('Eligible & active users'),
      value: usageUnavailable ? DASH : fmt.int(pop.total),
      meta: h('span', { title: windowText(policy) }, popMeta),
      onClick: () => goTab('usage'),
    }),
    costKpi,
    kpi({
      label: queueLabel,
      value: fmt.int(reviewCount),
      meta: h('span', null, queueMeta),
      onClick: () => goTab('review'),
    }),
    kpi({
      label: t('Suspended now'),
      value: fmt.int(suspendedCount),
      meta: h('div', { class: 'cell-stack' },
        h('span', null, policy.nextReset ? t('Restored at {time}', { time: fmt.dateTimeDay(policy.nextReset) }) : t('Restored when usage falls below the cap')),
        totals.serviceAccountsSuspended ? h('span', { class: 'cell-sub text-warning' }, t('Plus {n} service accounts blocked', { n: fmt.int(totals.serviceAccountsSuspended) })) : null),
      onClick: () => goTab('review'),
    })));

  const validTabs = ['usage', 'groups', 'projects', 'review', 'report', 'operations'];
  if (!validTabs.includes(activeTab)) activeTab = 'usage';

  const panels = {
    usage: h('div', { id: 'agy-panel-usage', class: ['agy-tab-panel', 'stack-lg'], role: 'tabpanel', 'aria-labelledby': 'agy-tab-usage' }),
    groups: h('div', { id: 'agy-panel-groups', class: ['agy-tab-panel', 'stack-lg'], role: 'tabpanel', 'aria-labelledby': 'agy-tab-groups' }),
    projects: h('div', { id: 'agy-panel-projects', class: ['agy-tab-panel', 'stack-lg'], role: 'tabpanel', 'aria-labelledby': 'agy-tab-projects' }),
    review: h('div', { id: 'agy-panel-review', class: ['agy-tab-panel', 'stack-lg'], role: 'tabpanel', 'aria-labelledby': 'agy-tab-review' }),
    report: h('div', { id: 'agy-panel-report', class: ['agy-tab-panel', 'stack-lg'], role: 'tabpanel', 'aria-labelledby': 'agy-tab-report' }),
    operations: h('div', { id: 'agy-panel-operations', class: ['agy-tab-panel', 'stack-lg'], role: 'tabpanel', 'aria-labelledby': 'agy-tab-operations' }),
  };

  /* ---- Tab 1: Users & model costs ---- */
  const selectedEmails = new Set();
  const knownEmails = new Set([...usersList, ...accountsList].map((u) => u.email).filter(Boolean));
  const bulkBarHost = h('div');

  const isActiveUser = (u) => u.hasUsage !== false && ((u.requests || 0) > 0 || (u.tokens || 0) > 0);
  const isOverOrBlocked = (u) => Boolean(u.overCap || u.state === SUSPENDED || u.state === 'BLOCKED_BY_ADMIN' || u.state === 'ALL_AI_BLOCKED' || (u.aiBlocked && u.aiBlocked.active));

  const defaultEnd = today();
  const defaultStart = addDays(defaultEnd, -29);
  const peopleState = {
    period: 'current',
    view: 'user',
    user: 'all',
    model: 'all',
    popFilter: 'all',
    typeFilter: 'all',
    groupFilter: 'all',
    projectFilter: 'all',
    customStart: defaultStart,
    customEnd: defaultEnd,
  };

  const userProjectsList = [...new Set([...usersList, ...accountsList].flatMap((u) => userProjectIds(u)))].sort();
  const listedRows = () => {
    if (peopleState.typeFilter === 'people') return usersList;
    return peopleState.typeFilter === 'accounts' ? accountsList : [...usersList, ...accountsList];
  };

  const currentFilteredUsers = () => listedRows().filter((u) => {
    if (peopleState.popFilter === 'active' && !isActiveUser(u)) return false;
    if (peopleState.popFilter === 'unused' && isActiveUser(u)) return false;
    if (peopleState.popFilter === 'over' && !isOverOrBlocked(u)) return false;
    if (peopleState.groupFilter !== 'all') {
      const gids = (u.groups || []).map((g) => (typeof g === 'string' ? g : g.id));
      if (peopleState.groupFilter === '__none__') {
        if (gids.length > 0) return false;
      } else if (!gids.includes(peopleState.groupFilter)) {
        return false;
      }
    }
    if (peopleState.projectFilter !== 'all') {
      const pids = userProjectIds(u);
      if (!pids.includes(peopleState.projectFilter)) return false;
    }
    return true;
  });

  const renderBulkBar = () => {
    for (const em of [...selectedEmails]) {
      if (!knownEmails.has(em)) selectedEmails.delete(em);
    }
    if (!admin || peopleState.period !== 'current' || peopleState.view !== 'user' || selectedEmails.size === 0) {
      mount(bulkBarHost);
      return;
    }
    const list = [...selectedEmails].sort();
    const done = () => { selectedEmails.clear(); ctx.rerender(); };
    const act = (label, iconName, onClick, cls = '') => h('button', { type: 'button', class: ['agy-bb-btn', cls], onclick: onClick },
      icon(iconName, { size: 14 }), h('span', null, label));
    mount(bulkBarHost, h('div', { class: 'agy-bulkbar', role: 'region', 'aria-label': t('Bulk actions for selected users') },
      h('span', { class: 'agy-bulkbar-count' }, fmt.int(list.length)),
      h('span', { class: 'agy-bulkbar-text' }, t('{n} users selected', { n: fmt.int(list.length) })),
      h('span', { class: 'agy-bb-sep', 'aria-hidden': 'true' }),
      h('div', { class: 'agy-bulkbar-actions' },
        act(t('Add to group'), 'users', () => openBulkAssignGroupModal(ctx, s, list, done)),
        act(t('Set bulk cap'), 'gauge', () => openBulkCapModal(ctx, s, list, done)),
        act(t('Allow'), 'unlock', () => runBulkSimpleAction(ctx, s, list, 'allow', done)),
        act(t('Clear rules'), 'refresh', () => runBulkSimpleAction(ctx, s, list, 'clear_rule', done)),
        act(t('Block'), 'lock', () => runBulkSimpleAction(ctx, s, list, 'block', done), 'danger')),
      h('span', { class: 'agy-bb-sep', 'aria-hidden': 'true' }),
      h('button', {
        type: 'button', class: 'agy-bb-close', title: t('Clear'), 'aria-label': t('Clear'),
        onclick: () => { selectedEmails.clear(); renderPeopleCard(); },
      }, icon('x', { size: 14 }))));
  };

  const makeSelectColumn = (visibleRows) => {
    const visibleEmails = visibleRows.filter((u) => !u.protected).map((u) => u.email).filter(Boolean);
    const selectedVisible = visibleEmails.filter((e) => selectedEmails.has(e)).length;
    const allChecked = visibleEmails.length > 0 && selectedVisible === visibleEmails.length;
    const selectAll = h('input', {
      type: 'checkbox',
      class: 'agy-row-check',
      checked: allChecked ? true : null,
      'aria-label': t('Select all visible users'),
      onchange: () => {
        if (selectAll.checked) visibleEmails.forEach((e) => selectedEmails.add(e));
        else visibleEmails.forEach((e) => selectedEmails.delete(e));
        renderPeopleCard();
      },
    });
    if (selectedVisible > 0 && selectedVisible < visibleEmails.length) selectAll.indeterminate = true;
    return {
      key: '_select',
      label: selectAll,
      width: '36px',
      sortable: false,
      csv: false,
      render: (u) => {
        if (u.protected) return h('span', { class: 'muted', title: t('Protected') }, icon('lock', { size: 13 }));
        const cb = h('input', {
          type: 'checkbox',
          class: 'agy-row-check',
          checked: selectedEmails.has(u.email) ? true : null,
          'aria-label': t('Select {email}', { email: u.email }),
          onchange: () => {
            if (cb.checked) selectedEmails.add(u.email);
            else selectedEmails.delete(u.email);
            renderBulkBar();
            const countNow = visibleEmails.filter((e) => selectedEmails.has(e)).length;
            selectAll.checked = visibleEmails.length > 0 && countNow === visibleEmails.length;
            selectAll.indeterminate = countNow > 0 && countNow < visibleEmails.length;
          },
        });
        return cb;
      },
    };
  };

  const budgetCell = (u) => {
    const own = u.exception && u.exception.type === 'limit' && isNum(u.exception.paidBudget);
    const b = u.credit ? u.credit.budget : (u.caps ? u.caps.paidBudget : null);
    const label = h('div', { class: 'cell-stack' }, h('span', { class: own ? 'fw-600' : '' }, budgetText(b)), h('span', { class: 'cell-sub' }, own ? t('Individual') : ruleSourceLabel(u.ruleSource, u.groups)));
    if (u.protected) return label;
    return h('div', { class: 'row nowrap cap-cell' },
      label,
      button({
        icon: 'edit', size: 'sm', title: t('Change paid budget'),
        onClick: () => {
          if (!requireAdmin(t('Change paid budget'))) return;
          if (isAccount(u)) editAccountCap(u, accountOptions(ctx, s, u));
          else editPersonCap(ctx, s, u);
        },
      }));
  };
  const creditColumns = (visibleRows) => [
    ...(admin ? [makeSelectColumn(visibleRows)] : []),
    { key: 'email', label: t('User'), render: (u) => userRichCell(u), value: (u) => u.email || '', csv: (u) => u.email || '' },
    {
      key: 'models', label: t('Models & cost'), sortable: false,
      render: (u) => modelCostCell(u.byModel, 'USD'),
      csv: (u) => (u.byModel || []).map((m) => `${m.model}:${isNum(m.cost) ? m.cost : m.tokens}`).join('|'),
    },
    { key: 'estimatedCost', label: t('This week'), align: 'num', value: (u) => u.estimatedCost, render: (u) => h('div', { class: 'cell-stack' }, quotaCostCell(u, 'USD', { showSub: false, costField: 'estimatedCost' }), h('span', { class: 'cell-sub' }, isNum(u.tokens) ? t('{n} tokens', { n: fmt.compact(u.tokens) }) : DASH), meteringLine(u)) },
    ...meteringColumns(visibleRows, { exportOnly: true }),
    { key: 'freeWeek', label: t('Free credit this week'), align: 'num', value: (u) => (u.credit ? u.credit.freeUsedWeek : null), render: (u) => creditWeekCell(u.credit), csv: (u) => (u.credit ? u.credit.freeUsedWeek : '') },
    { key: 'paidMonth', label: t('Paid this month'), align: 'num', value: (u) => (u.credit ? u.credit.paidMonth : null), render: (u) => paidMonthCell(u.credit), csv: (u) => (u.credit ? u.credit.paidMonth : '') },
    { key: 'budget', label: t('Paid budget'), align: 'num', value: (u) => (u.credit ? u.credit.budget : null), render: budgetCell, csv: (u) => (u.credit && isNum(u.credit.budget) ? u.credit.budget : '') },
    { key: 'state', label: t('Status'), render: (u) => userStatusCell(u, ctx, s), value: (u) => u.state || '' },
  ];
  const periodColumns = (visibleRows) => [
    ...(admin ? [makeSelectColumn(visibleRows)] : []),
    { key: 'email', label: t('User'), render: (u) => userRichCell(u), value: (u) => u.email || '', csv: (u) => u.email || '' },
    {
      key: 'models', label: t('Models & cost'), sortable: false,
      render: (u) => modelCostCell(u.byModel, ccy),
      csv: (u) => (u.byModel || []).map((m) => `${m.model}:${isNum(m.cost) ? m.cost : m.tokens}`).join('|'),
    },
    {
      key: 'tokens', label: t('Tokens'), align: 'num',
      render: (u) => (isNum(u.tokens)
        ? h('div', { class: 'cell-stack' },
          h('span', { class: u.tokens > 0 ? 'fw-600 tabular' : 'text-muted tabular' }, fmt.compact(u.tokens)),
          h('span', { class: 'cell-sub' }, t('{n} requests', { n: fmt.int(u.requests) })))
        : h('span', { class: 'text-muted' }, DASH)),
      value: (u) => u.tokens,
      csv: (u) => (isNum(u.tokens) ? u.tokens : ''),
    },
    {
      key: 'estimatedCost', label: t('Estimated cost'), align: 'num',
      render: (u) => withMetering(quotaCostCell(u, ccy, { showSub: true, costField: 'estimatedCost' }), u),
      value: (u) => u.estimatedCost,
      csv: (u) => {
        const qb = u.quotaBreakdown || {};
        const base = isNum(u.estimatedCost) ? String(u.estimatedCost) : '';
        return qb.includedTokens > 0 ? `${base} (regular:${qb.includedTokens}tok,overage:${qb.overageTokens || 0}tok)` : base;
      },
    },
    ...meteringColumns(visibleRows, { exportOnly: true }),
    { key: 'capUsage', label: t('Cap usage'), align: 'num', value: (u) => u.capUsage, render: (u) => capUsageCell(u.capUsage) },
    {
      key: 'costCap', label: t('Cost cap'), align: 'num', value: (u) => (u.caps ? u.caps.costCap : null),
      render: (u) => {
        const own = u.exception && u.exception.type === 'limit' && isNum(u.exception.costCap);
        const byGroup = !own && (u.effectiveSource === 'group' || String(u.ruleSource || '').startsWith('group:'));
        const capVal = u.caps ? u.caps.costCap : null;
        const ps = policySourceBadges(u, { compact: true });
        const srcText = own ? t('Individual') : ruleSourceLabel(u.ruleSource, u.groups);
        const label = h('div', { class: 'cell-stack', style: 'align-items:flex-end' },
          h('span', { class: (own || byGroup) ? 'fw-600 tabular' : 'tabular' }, isNum(capVal) && capVal > 0 ? fmt.currency(capVal, ccy) : t('None')),
          ps || h('span', { class: ['cell-sub', byGroup ? 'text-accent' : ''] }, srcText));
        if (u.protected) return label;
        return h('div', { class: 'row nowrap cap-cell' }, label, button({
          icon: 'edit', size: 'sm', title: t('Change cost cap'),
          onClick: () => {
            if (!requireAdmin(t('Change cost cap'))) return;
            if (isAccount(u)) editAccountCap(u, accountOptions(ctx, s, u));
            else editPersonCap(ctx, s, u);
          },
        }));
      },
      csv: (u) => (u.caps ? u.caps.costCap : ''),
    },
    { key: 'state', label: t('Status'), render: (u) => userStatusCell(u, ctx, s), value: (u) => u.state || '' },
  ];
  const buildAgyPeriodGroups = () => {
    const ms = availableMonthsFor('antigravity');
    const curYm = today().slice(0, 7);
    const groups = [{
      label: null,
      items: [{
        value: 'current',
        label: t('Current cap period'),
        shortLabel: t('Current cap period'),
        desc: capPeriodText(policy) || null,
        tag: t('Active'),
        tagTone: 'accent',
      }],
    }];
    if (ms.length) {
      groups.push({
        label: t('By month'),
        items: ms.map((m) => {
          const mr = monthRange(m);
          const isCur = m === curYm;
          return {
            value: `month:${m}`,
            label: m,
            shortLabel: isCur ? `${m} (${t('Month to date')})` : m,
            desc: mr ? fmt.dateRange(mr.start, mr.end) : null,
            tag: isCur ? t('In progress') : null,
            tagTone: isCur ? 'accent' : null,
          };
        }),
      });
    }
    groups.push({
      label: t('Quick ranges'),
      items: [
        { value: 'days:7', label: t('Last 7 days'), shortLabel: t('Last 7 days') },
        { value: 'days:30', label: t('Last 30 days'), shortLabel: t('Last 30 days') },
        { value: 'days:90', label: t('Last 90 days'), shortLabel: t('Last 90 days') },
        {
          value: 'custom',
          label: t('Custom date range'),
          shortLabel: peopleState.period.startsWith('custom:')
            ? `${peopleState.customStart} ~ ${peopleState.customEnd}`
            : t('Custom date range'),
          desc: t('Pick start and end dates'),
          tag: t('Custom'),
          tagTone: 'info',
        },
      ],
    });
    return { groups, months: ms };
  };
  let agyPeriods = buildAgyPeriodGroups();
  let prevMonth = agyPeriods.months[1] || null;
  const historyCache = new Map();
  let historySeq = 0;
  let historyAbort = null;
  const peopleHost = h('div');
  const peopleSub = h('span');
  const flatPeopleModels = () => flattenUserModels(listedRows());

  const currentSubtitle = () => (credit
    ? t('This week {range} \u00b7 paid this month from the 1st', { range: capPeriodText(policy) || windowText(policy) })
    : t('Cap period {range} \u00b7 usage as of {time}', { range: capPeriodText(policy) || DASH, time: fmt.dateTime(policy.windowEnd) }));

  let periodSel = null;
  const peopleDateBar = createDateRangeControls({
    start: peopleState.customStart,
    end: peopleState.customEnd,
    onApply: (sVal, eVal) => {
      peopleState.customStart = sVal;
      peopleState.customEnd = eVal;
      const key = `custom:${sVal}..${eVal}`;
      peopleState.period = key;
      peopleState.user = 'all';
      peopleState.model = 'all';
      agyPeriods = buildAgyPeriodGroups();
      if (periodSel) periodSel.setOptions({ groups: agyPeriods.groups }, 'custom');
      renderPeopleCard();
    },
  });
  peopleDateBar.hidden = true;

  const selectPeriod = (next) => {
    if (next === 'custom') {
      const { start, end } = peopleDateBar.getValues();
      peopleState.customStart = start || peopleState.customStart;
      peopleState.customEnd = end || peopleState.customEnd;
      const key = `custom:${peopleState.customStart}..${peopleState.customEnd}`;
      peopleState.period = key;
      peopleState.user = 'all';
      peopleState.model = 'all';
      peopleDateBar.hidden = false;
      agyPeriods = buildAgyPeriodGroups();
      if (periodSel) periodSel.setOptions({ groups: agyPeriods.groups }, 'custom');
      renderPeopleCard();
      setTimeout(() => peopleDateBar.focusStart(), 30);
      return;
    }
    peopleDateBar.hidden = !String(next || '').startsWith('custom:');
    if (peopleState.period === next) return;
    peopleState.period = next;
    peopleState.user = 'all';
    peopleState.model = 'all';
    const selVal = String(next || '').startsWith('custom:') ? 'custom' : next;
    if (periodSel && periodSel.getValue && periodSel.getValue() !== selVal) periodSel.setValue(selVal);
    renderPeopleCard();
  };

  const historyColumns = (histCcy, histRows) => [
    { key: 'email', label: t('User'), render: (u) => userCell(u.email) },
    {
      key: 'models', label: t('Models & cost'), sortable: false,
      render: (u) => modelCostCell(u.byModel, histCcy),
      csv: (u) => (u.byModel || []).map((m) => `${m.model}:${isNum(m.cost) ? m.cost : m.tokens}`).join('|'),
    },
    {
      key: 'tokens', label: t('Tokens'), align: 'num',
      render: (u) => (isNum(u.tokens)
        ? h('div', { class: 'cell-stack' },
          h('span', { class: 'fw-600' }, fmt.compact(u.tokens)),
          h('span', { class: 'cell-sub' }, t('{n} requests', { n: fmt.int(u.requests) })))
        : h('span', { class: 'text-muted' }, DASH)),
      value: (u) => u.tokens,
    },
    {
      key: 'estimatedCost', label: t('Estimated cost'), align: 'num',
      render: (u) => withMetering(quotaCostCell(u, histCcy, { showSub: true, costField: 'estimatedCost' }), u),
      value: (u) => u.estimatedCost,
    },
    ...meteringColumns(histRows, { exportOnly: true }),
    {
      key: 'lastActive', label: t('Last active'), align: 'num',
      render: (u) => (u.lastActive
        ? h('div', { class: 'cell-stack' },
          h('span', null, fmt.dateTime(u.lastActive)),
          h('span', { class: 'cell-sub' }, fmt.relative(u.lastActive)))
        : h('span', { class: 'text-muted' }, DASH)),
      value: (u) => u.lastActive || '',
    },
  ];

  const renderHistoricalData = (res) => {
    const d = (res && res.data) || {};
    const histCcy = d.currency || ccy;
    const rows = Array.isArray(d.users) ? d.users : [];
    const notice = warningsNotice(res && res.meta && res.meta.warnings);
    const hTotals = d.totals || {};
    peopleSub.textContent = d.start && d.end
      ? t('{start} \u2013 {end} ({tz}) \u00b7 historical view (caps enforce on the current period)', {
        start: fmt.date(d.start, 'long'), end: fmt.date(d.end, 'long'), tz: d.timezone || policy.resetTimezone || 'UTC',
      })
      : t('Historical view \u00b7 caps enforce on the current period');
    const hQb = extractQuota(hTotals);
    let histIncText = '';
    if (hQb && hQb.hasIncluded) {
      if (hQb.excludeIncludedQuota) {
        const savedVal = isNum(hQb.includedWaivedCost) && hQb.includedWaivedCost > 0 ? hQb.includedWaivedCost : hQb.includedListValue;
        if (hQb.hasOverage) {
          histIncText = isNum(savedVal) && savedVal > 0
            ? ` \u00b7 ${t('Included {tok} (~{saved} saved) \u00b7 Overage {ov}', { tok: fmt.compact(hQb.includedTokens), saved: money(savedVal, histCcy), ov: money(hQb.overageCost || 0, histCcy) })}`
            : ` \u00b7 ${t('Included {tok} ({zero}) \u00b7 Overage {ov}', { tok: fmt.compact(hQb.includedTokens), zero: fmt.currency(0, histCcy), ov: money(hQb.overageCost || 0, histCcy) })}`;
        } else {
          histIncText = isNum(savedVal) && savedVal > 0
            ? ` \u00b7 ${t('Regular {tok} ({zero} · ~{v} saved)', { tok: fmt.compact(hQb.includedTokens), zero: fmt.currency(0, histCcy), v: money(savedVal, histCcy) })}`
            : ` \u00b7 ${t('Regular {tok} ({zero})', { tok: fmt.compact(hQb.includedTokens), zero: fmt.currency(0, histCcy) })}`;
        }
      } else if (hQb.hasOverage) {
        histIncText = isNum(hQb.includedBilledCost) && isNum(hQb.overageCost)
          ? ` \u00b7 ${t('Regular {tok} ({inc}) \u00b7 Overage {ovTok} ({ov})', {
            tok: fmt.compact(hQb.includedTokens),
            inc: money(hQb.includedBilledCost, histCcy),
            ovTok: fmt.compact(hQb.overageTokens),
            ov: money(hQb.overageCost, histCcy),
          })}`
          : ` \u00b7 ${t('Regular {tok} \u00b7 Overage {ovTok}', { tok: fmt.compact(hQb.includedTokens), ovTok: fmt.compact(hQb.overageTokens) })}`;
      } else {
        histIncText = isNum(hQb.includedBilledCost)
          ? ` \u00b7 ${t('Regular {tok} ({v})', { tok: fmt.compact(hQb.includedTokens), v: money(hQb.includedBilledCost, histCcy) })}`
          : ` \u00b7 ${t('Regular {tok} \u00b7 billed', { tok: fmt.compact(hQb.includedTokens) })}`;
      }
    }
    const summaryBar = rows.length ? h('div', { class: 'card-body flush-top' },
      h('div', { class: 'row wrap muted' },
        h('span', null, `${t('{users} users \u00b7 {requests} requests \u00b7 {tokens} tokens \u00b7 Estimated cost {cost}', {
          users: fmt.int(hTotals.users),
          requests: fmt.int(hTotals.requests),
          tokens: fmt.compact(hTotals.tokens),
          cost: money(hTotals.estimatedCost, histCcy),
        })}${histIncText}`), meteringLine(hTotals))) : null;
    const exportBase = `antigravity-usage-${d.period || peopleState.period.replace(':', '-')}`;
    const histRange = d.start && d.end ? { start: d.start, end: d.end, key: peopleState.period, scope: 'antigravity' } : null;
    let content;
    if (!rows.length) {
      content = emptyState({
        icon: 'file-text', compact: true,
        title: t('No Antigravity usage was recorded in this period.'),
        body: t('Usage appears when Antigravity for organizations writes its inference log with Metadata logging turned on.'),
      });
    } else if (peopleState.view === 'models') {
      content = userModelBreakdownTable(ctx, flattenUserModels(rows), {
        state: peopleState,
        onFilter: () => renderHistoricalData(res),
        ccy: histCcy,
        showCreditTag: credit,
        exportName: `${exportBase}-by-model`,
        drawerRange: histRange,
      });
    } else {
      content = dataTable({
        columns: historyColumns(histCcy, rows),
        rows, pageSize: 15, exportName: exportBase,
        initialSort: { key: 'tokens', dir: 'desc' },
        emptyText: t('No Antigravity usage was recorded in this period.'),
        onRowClick: (u) => u.uid && openUserDrawer(u.uid, { email: u.email, range: histRange, scope: 'antigravity', onChanged: () => ctx.rerender() }),
      });
    }
    mount(bulkBarHost);
    mount(peopleHost, notice ? h('div', { class: 'card-body flush-top' }, notice) : null, summaryBar, content);
  };

  const loadHistoricalPeriod = async (periodKey) => {
    const cached = historyCache.get(periodKey);
    if (cached) {
      renderHistoricalData(cached);
      return;
    }
    if (historyAbort) historyAbort.abort();
    historyAbort = new AbortController();
    const seq = ++historySeq;
    const onPageAbort = () => historyAbort && historyAbort.abort();
    if (ctx.signal) ctx.signal.addEventListener('abort', onPageAbort, { once: true });
    peopleSub.textContent = t('Historical view \u00b7 caps enforce on the current period');
    mount(bulkBarHost);
    mount(peopleHost, h('div', { class: 'card-body' }, skeleton('table')));
    const params = {};
    if (periodKey.startsWith('days:')) params.days = periodKey.slice(5);
    else if (periodKey.startsWith('month:')) params.month = periodKey.slice(6);
    else if (periodKey.startsWith('custom:')) {
      const [sDate, eDate] = periodKey.slice(7).split('..');
      if (sDate && eDate) {
        params.start = sDate;
        params.end = eDate;
      }
    }
    if (store.project && store.project !== 'all') params.project = store.project;
    try {
      const res = await api.get('/api/v1/governance/antigravity/usage', params, { signal: historyAbort.signal });
      if (seq !== historySeq || ctx.signal.aborted) return;
      historyCache.set(periodKey, res);
      renderHistoricalData(res);
    } catch (err) {
      if (isAbort(err) || seq !== historySeq || ctx.signal.aborted) return;
      mount(peopleHost, h('div', { class: 'card-body' }, errorState(err, { compact: true, onRetry: () => loadHistoricalPeriod(periodKey) })));
    }
  };

  function renderPeopleCard() {
    if (peopleState.period !== 'current') {
      loadHistoricalPeriod(peopleState.period);
      return;
    }
    if (historyAbort) { historyAbort.abort(); historyAbort = null; }
    historySeq += 1;
    peopleSub.textContent = currentSubtitle();
    const noCurrentActivity = isNum(totals.requests) && totals.requests === 0 && isNum(prereq.recentRequests) && prereq.recentRequests > 0;
    if (Array.isArray(s.users) && !s.users.length && !accountsList.length && noCurrentActivity) {
      const actions = [
        button({ label: t('View last 30 days'), size: 'sm', variant: 'primary', onClick: () => selectPeriod('days:30') }),
      ];
      if (prevMonth) {
        actions.push(button({ label: t('View {month}', { month: prevMonth }), size: 'sm', onClick: () => selectPeriod(`month:${prevMonth}`) }));
      }
      mount(bulkBarHost);
      mount(peopleHost, emptyState({
        icon: 'calendar',
        compact: true,
        title: t('No Antigravity usage in the current cap period yet'),
        body: t('Recent activity exists ({users} users \u00b7 {requests} requests in the last {days} days, last active {when}). Switch the period below to inspect historical usage.', {
          users: fmt.int(prereq.recentUsers || 0),
          requests: fmt.int(prereq.recentRequests),
          days: fmt.int(prereq.recentLookbackDays || 30),
          when: prereq.lastActivityAt ? fmt.relative(prereq.lastActivityAt) : DASH,
        }),
        action: h('div', { class: 'row wrap' }, actions),
      }));
      return;
    }
    const curRange = capDrawerRange(policy);
    if (peopleState.view === 'models') {
      mount(bulkBarHost);
      mount(peopleHost, userModelBreakdownTable(ctx, flatPeopleModels(), {
        state: peopleState,
        onFilter: renderPeopleCard,
        ccy: credit ? 'USD' : ccy,
        showCreditTag: credit,
        exportName: 'antigravity-user-models',
        drawerRange: curRange,
      }));
      return;
    }
    const shownList = listedRows();
    const activeN = shownList.filter(isActiveUser).length;
    const unusedN = shownList.length - activeN;
    const overN = shownList.filter(isOverOrBlocked).length;
    const popChips = h('div', { class: 'chips' }, [
      ['all', t('All ({n})', { n: fmt.int(shownList.length) })],
      ['active', t('Active ({n})', { n: fmt.int(activeN) })],
      ['unused', t('Unused ({n})', { n: fmt.int(unusedN) })],
      ['over', t('Over cap / Blocked ({n})', { n: fmt.int(overN) })],
    ].map(([k, lbl]) => chip(lbl, {
      pressed: peopleState.popFilter === k,
      onClick: () => { peopleState.popFilter = k; renderPeopleCard(); },
    })));
    const groupOpts = [
      { value: 'all', label: t('All groups') },
      ...(groupsSum.items || []).map((g) => ({
        value: g.id,
        label: isNum(g.priority) ? `${g.name || g.id} (#${g.priority})` : `${g.name || g.id} (${t('Default')})`,
      })),
      { value: '__none__', label: t('No group') },
    ];
    if (peopleState.groupFilter !== 'all' && !groupOpts.some((o) => o.value === peopleState.groupFilter)) {
      peopleState.groupFilter = 'all';
    }
    const groupSel = (groupsSum.items || []).length
      ? selectInput(groupOpts, peopleState.groupFilter, (v) => { peopleState.groupFilter = v; renderPeopleCard(); }, { 'aria-label': t('Filter by group') })
      : null;
    const projOpts = [
      { value: 'all', label: t('All projects') },
      ...userProjectsList.map((pid) => ({ value: pid, label: pid })),
    ];
    if (peopleState.projectFilter !== 'all' && !projOpts.some((o) => o.value === peopleState.projectFilter)) {
      peopleState.projectFilter = 'all';
    }
    const projSel = userProjectsList.length > 1
      ? selectInput(projOpts, peopleState.projectFilter, (v) => { peopleState.projectFilter = v; renderPeopleCard(); }, { 'aria-label': t('Filter by project') })
      : null;
    const typeSel = accountsList.length ? selectInput([
      { value: 'all', label: t('People and service accounts') },
      { value: 'people', label: t('People ({n})', { n: fmt.int(usersList.length) }) },
      { value: 'accounts', label: t('Service accounts ({n})', { n: fmt.int(accountsList.length) }) },
    ], peopleState.typeFilter, (v) => { peopleState.typeFilter = v; renderPeopleCard(); }, { 'aria-label': t('Filter by type') }) : null;
    const toolbar = h('div', { class: 'row wrap agy-user-filters' }, popChips, typeSel, groupSel, projSel);
    const filteredRows = s.users === null ? null : currentFilteredUsers();
    const recentBanner = noCurrentActivity && usersList.length > 0
      ? h('div', { class: 'card-body flush-top' }, banner({
        tone: 'info',
        title: t('No usage in the current cap period yet — showing {n} eligible users', { n: fmt.int(usersList.length) }),
        text: t('Recent activity exists ({users} users \u00b7 {requests} requests in the last {days} days). You can assign groups or caps to eligible users below, or inspect recent usage.', {
          users: fmt.int(prereq.recentUsers || 0),
          requests: fmt.int(prereq.recentRequests),
          days: fmt.int(prereq.recentLookbackDays || 30),
        }),
        actions: h('div', { class: 'row wrap' },
          button({ label: t('View last 30 days'), size: 'sm', onClick: () => selectPeriod('days:30') }),
          prevMonth ? button({ label: t('View {month}', { month: prevMonth }), size: 'sm', onClick: () => selectPeriod(`month:${prevMonth}`) }) : null),
      }))
      : null;
    renderBulkBar();
    mount(peopleHost,
      recentBanner,
      dataTable({
        columns: credit ? creditColumns(filteredRows || []) : periodColumns(filteredRows || []),
        rows: filteredRows, pageSize: 15, exportName: 'antigravity-usage',
        initialSort: credit ? { key: 'paidMonth', dir: 'desc' } : { key: 'tokens', dir: 'desc' },
        toolbar,
        emptyText: peopleState.popFilter === 'all' && peopleState.groupFilter === 'all' && peopleState.projectFilter === 'all'
          ? t('No Antigravity usage or eligible users found in this workspace.')
          : t('No users match the selected filter.'),
        unavailableText: t('Usage and IAM data could not be read, so the user population is unknown.'),
        onRowClick: (u) => u.uid && openUserDrawer(u.uid, { email: u.email, range: curRange, scope: 'antigravity', onChanged: () => ctx.rerender() }),
      }),
      bulkBarHost);
  }
  periodSel = dropdownSelect({
    groups: agyPeriods.groups,
    value: peopleState.period,
    onChange: (v) => selectPeriod(v),
    iconName: 'calendar',
    ariaLabel: t('Period'),
    compact: true,
    align: 'end',
  });
  const unsubPeopleMonths = on('availableMonths', () => {
    agyPeriods = buildAgyPeriodGroups();
    prevMonth = agyPeriods.months[1] || null;
    const selVal = String(peopleState.period || '').startsWith('custom:') ? 'custom' : peopleState.period;
    periodSel.setOptions({ groups: agyPeriods.groups }, selVal);
  });
  if (ctx.signal) ctx.signal.addEventListener('abort', () => unsubPeopleMonths(), { once: true });
  const peopleToggle = segmented(
    [{ value: 'user', label: t('By user') }, { value: 'models', label: t('By user & model') }],
    'user', (v) => { peopleState.view = v; renderPeopleCard(); }, { label: t('View by') });
  renderPeopleCard();
  panels.usage.append(card({
    title: t('Users & model costs'),
    subtitle: peopleSub,
    actions: h('div', { class: 'row wrap ag-card-controls' }, periodSel, peopleDateBar, peopleToggle),
    flush: true, source: prereq.inferenceLog || undefined,
    body: peopleHost,
  }));

  /* ---- Tab 2 (lazy): Groups & priority policies ---- */
  let groupsMounted = false;
  const mountGroupsTab = () => {
    if (groupsMounted) return;
    groupsMounted = true;
    panels.groups.append(groupsSection(ctx, s));
  };

  /* ---- Tab 2b (lazy): Project hard caps ---- */
  let projectsMounted = false;
  const mountProjectsTab = () => {
    if (projectsMounted) return;
    projectsMounted = true;
    panels.projects.append(projectCapsTabSection(ctx, s));
  };

  /* ---- Tab 3: Review & access ---- */
  // Requests for a higher cap hold names and reasons, so only administrators see them. The number arrives after the page.
  let openRequests = 0;
  const reviewTone = () => (reviewCount + openRequests > 0 ? 'warning' : '');
  const reviewTotal = () => reviewCount + suspendedCount + (s.exceptions || []).length + openRequests;
  if (admin && ((s.features || {}).capRequests)) {
    panels.review.append(capRequestsCard(ctx, {
      onCount: (n) => { openRequests = n || 0; if (tabBar) tabBar.setCount('review', reviewTotal(), reviewTone()); },
      onApproved: () => rerenderFresh(ctx),
    }));
  }
  panels.review.append(queueCard(ctx, s), suspendedCard(ctx, s), exceptionsCard(ctx, s));
  const manual = s.manualActions || [];
  if (s.manualActions === null || s.manualActions === undefined || manual.length) {
    const manualBody = (s.manualActions === null || s.manualActions === undefined)
      ? emptyState({ icon: 'alert-triangle', tone: 'warning', title: t('Cannot be determined'), body: t('Manual actions are computed only when both the IAM policy and the usage telemetry can be read.'), compact: true })
      : dataTable({
        columns: [
          { key: 'email', label: t('User'), render: (r) => userCell(r.email) },
          { key: 'state', label: t('State'), render: (r) => statusBadge(r.state, { size: 'sm' }) },
          { key: 'reason', label: t('Reason'), render: (r) => badge(reasonLabel(r.reason) || DASH, 'info', { size: 'sm' }) },
          { key: 'remediation', label: t('Remediation'), sortable: false, wrap: true, render: (r) => h('span', { class: 'cell-sub' }, t(REMEDIATION[r.reason] || r.remediation || '')) },
        ],
        rows: manual, pageSize: 8, exportName: 'antigravity-manual-actions', searchable: manual.length > 8,
      });
    panels.review.append(card({
      title: t('Manual action required'), subtitle: t('Users whose access cannot be enforced through individual project bindings'), flush: true,
      body: manualBody,
    }));
  }

  /* ---- Tab 4 (lazy): Monthly report & cloud agent activity ---- */
  let reportMounted = false;
  const mountReportTab = () => {
    if (reportMounted) return;
    reportMounted = true;
    panels.report.append(billingReportCard(ctx), agentActivityCard(ctx));
  };

  /* ---- Tab 5 (lazy): Policy, enforcement job, gates, audit log & prerequisites ---- */
  let opsMounted = false;
  const mountOpsTab = () => {
    if (opsMounted) return;
    opsMounted = true;
    panels.operations.append(opsFourAxisGuideCard(goTab));
    panels.operations.append(projectCoverageOpsCard(ctx, s));
    const row1 = h('div', { class: 'grid' });
    const pricing = policy.pricing || {};
    const unlimitedBadge = () => badge(t('No limit (default)'), 'neutral', { size: 'sm' });
    const policyCard = card({
      title: t('Cap policy'),
      subtitle: credit ? t('Default limits per person, in USD') : t('Default: No limit (applied only when set)'),
      actions: button({
        label: t('Edit policy'), icon: 'edit', size: 'sm', variant: 'primary',
        onClick: () => {
          if (!requireAdmin(t('Edit policy'))) return;
          editPolicy(ctx, policy);
        },
      }),
      body: credit ? kv([
        [t('Caps'), t('Weekly free credit + monthly paid budget')],
        [t('Credit per person'), t('{m} a month ({w} a week, Gemini models only)', { m: usd(policy.creditPerUserMonth), w: usd(policy.creditPerWeek) })],
        [t('Paid budget per person'), budgetText(policy.paidBudgetMonth)],
        [t('Organization paid budget'), isNum(policy.orgPaidBudgetMonth) ? t('{v} ({used} used this month)', { v: usd(policy.orgPaidBudgetMonth), used: usd(policy.orgPaidMonth) }) : t('No limit')],
        [t('Multi-project scope'), capScopeLabel(policy.capScope)],
        ...groupPolicyRows(policy),
        [t('Weekly reset'), resetText(policy)],
        [t('Budget month'), t('From the 1st at 00:00 ({tz})', { tz: policy.resetTimezone || 'UTC' })],
        policy.tokenCap || policy.requestCap ? [t('Weekly token and request caps'), weeklyCapsText(policy)] : null,
        [t('Token prices'), pricingSummary(pricing, 'USD')],
        [t('Change budget'), t('At most {n} suspensions per run', { n: fmt.int(policy.changeBudget) })],
        [t('Usage source'), { caps_api: policy.capsUsageSource === 'logging' ? t('Caps API (Cloud Logging only)') : 'Caps API', bigquery: t('BigQuery log sink'), logging: t('Cloud Logging API'), unavailable: t('Unavailable') }[s.usageSource] || s.usageSource],
      ]) : kv([
        [t('Capped services'), serviceNames(capped)],
        policy.serviceAccountCaps ? [t('Service accounts'), policy.serviceAccountCaps === 'inherit' ? badge(t('Default caps block them too'), 'warning', { size: 'sm' }) : t('Default caps only alert about them')] : null,
        [t('Cost cap per person'), policy.costCap ? h('span', { class: 'fw-600' }, fmt.currency(policy.costCap, ccy), pricing.configured ? null : h('span', { class: 'text-warning' }, ` \u00b7 ${t('no token prices')}`)) : unlimitedBadge()],
        [t('Token cap'), policy.tokenCap ? h('span', { class: 'fw-600' }, fmt.int(policy.tokenCap)) : unlimitedBadge()],
        [t('Request cap'), policy.requestCap ? h('span', { class: 'fw-600' }, fmt.int(policy.requestCap)) : unlimitedBadge()],
        [t('Regular quota billing'), h('div', { class: 'row wrap' },
          policy.excludeIncludedQuota
            ? badge(t('Exempt ({zero}; Overage only)', { zero: fmt.currency(0, ccy) }), 'success', { size: 'sm' })
            : badge(t('Bill all usage (default)'), 'info', { size: 'sm' }),
          policy.quotaToggleSupported === false
            ? h('span', { class: 'cell-sub', title: t('Runtime Regular Quota switching requires Caps API v1.5.0+.') }, t('Caps API v1.5+ required to switch'))
            : null)],
        [t('Multi-project scope'), capScopeLabel(policy.capScope)],
        ...groupPolicyRows(policy),
        [t('Settlement period'), periodLabel(policy)],
        [t('Period reset'), resetText(policy)],
        [t('Token prices'), pricingSummary(pricing, ccy)],
        [t('Change budget'), t('At most {n} suspensions per run', { n: fmt.int(policy.changeBudget) })],
        [t('Usage source'), { caps_api: policy.capsUsageSource === 'logging' ? t('Caps API (Cloud Logging only)') : 'Caps API', bigquery: t('BigQuery log sink'), logging: t('Cloud Logging API'), unavailable: t('Unavailable') }[s.usageSource] || s.usageSource],
      ]),
    });
    const priceTable = usedPriceTable(pricing, ccy);
    if (priceTable) policyCard.bodyEl.append(h('div', { class: 'policy-prices' }, priceTable));
    policyCard.classList.add('span-5');
    const gatesCard = card({ title: t('Safety gates'), subtitle: t('Evaluated before any IAM change'), body: gateList(s.gates, backendOf(s)) });
    gatesCard.classList.add('span-7');
    if (hooks && !backendOf(s)) {
      hooks.onEnforcement = (e) => { if (e && e.backend) mount(gatesCard.bodyEl, gateList(s.gates, e.backend)); };
      if (hooks.enforcement) hooks.onEnforcement(hooks.enforcement);
    }
    row1.append(policyCard, gatesCard);
    panels.operations.append(row1);
    panels.operations.append(enforcementStatusCard(ctx, s, hooks));

    const segments = Object.keys(IAM_STATE_LABELS).map((st) => ({ label: t(IAM_STATE_LABELS[st]), value: (pop.byState || {})[st] || 0, color: IAM_STATE_COLORS[st] }));
    panels.operations.append(card({
      title: t('Access state population'), subtitle: t('Users with usage in the window or a cap state in the Caps API'),
      body: pop.byState ? h('div', null, proportionBar(segments), h('div', { class: 'state-legend' }, segments.map((sg) => {
        const sw = h('span', { class: 'swatch round' });
        sw.style.setProperty('background', sg.color);
        return h('div', { class: 'sl-row' }, sw, h('span', null, sg.label), h('strong', null, fmt.int(sg.value)));
      }))) : emptyState({ icon: 'alert-triangle', tone: 'warning', compact: true, title: t('Population unknown'), body: t('Usage and IAM data could not be read, so the user population is unknown.') }),
    }));

    const row3 = h('div', { class: 'grid' });
    const auditHost = h('div');
    const auditCard = card({ title: t('Administrative audit log'), subtitle: t('Actions by this control plane and agy-admin'), flush: true, body: auditHost, source: 'logs/agy-admin%2Fadmin_actions' });
    auditCard.classList.add('span-8');
    const prereqCard = card({ title: t('Enforcement prerequisites'), subtitle: t('Permissions, logging and telemetry'), body: prerequisites(ctx, s.prerequisites || {}) });
    prereqCard.classList.add('span-4');
    row3.append(auditCard, prereqCard);
    panels.operations.append(row3);

    if (!admin) {
      append(auditHost, [emptyState({
        icon: 'lock',
        compact: true,
        title: t('Administrator access required'),
        body: t('Only administrators can view the administrative audit log.'),
      })]);
    } else {
      load(auditHost, () => api.get('/api/v1/governance/audit-log', { limit: 50 }, { signal: ctx.signal }), (res) => {
        const raw = res.data.items;
        const items = raw || [];
        const auditWarnings = warningsNotice(res.meta && res.meta.warnings);
        let content;
        if (raw === null || raw === undefined) {
          content = emptyState({ icon: 'alert-triangle', tone: 'warning', title: t('Audit log unavailable'), body: t('The administrative audit log could not be read. Grant the service identity roles/logging.viewer.'), compact: true });
        } else if (items.length) {
          content = dataTable({
            columns: [
              { key: 'time', label: t('Time'), render: (r) => fmt.dateTime(r.time, true), value: (r) => r.time },
              { key: 'actor', label: t('Actor'), render: (r) => h('span', { class: 'truncate' }, r.actor || DASH) },
              { key: 'action', label: t('Action'), render: (r) => actionCell(r.action) },
              { key: 'target', label: t('Target'), render: (r) => h('span', { class: 'truncate' }, r.target || DASH) },
              { key: 'tool', label: t('Source'), render: (r) => badge(r.tool || DASH, r.tool === 'control-plane' ? 'accent' : 'neutral', { size: 'sm' }) },
              { key: 'result', label: t('Result'), render: (r) => statusBadge(r.result, { size: 'sm' }) },
            ],
            rows: items, pageSize: 8, searchable: false, exportName: 'antigravity-audit-log',
          });
        } else {
          content = emptyState({ icon: 'file-text', title: t('No administrative actions'), body: t('Enforcement runs, review decisions, exception rules and allow or disallow actions are recorded here.'), compact: true });
        }
        append(auditHost, [auditWarnings && raw ? h('div', { class: 'card-body flush-top' }, auditWarnings) : null, content]);
      }, { skeletonKind: 'table', signal: ctx.signal });
    }
  };

  const syncTabs = (id) => {
    activeTab = id;
    Object.entries(panels).forEach(([k, p]) => { p.hidden = k !== id; });
    if (id === 'groups') mountGroupsTab();
    if (id === 'projects') mountProjectsTab();
    if (id === 'report') mountReportTab();
    if (id === 'operations') mountOpsTab();
  };

  const uncoveredCount = (cov && Array.isArray(cov.uncovered)) ? cov.uncovered.length : 0;
  const opsIssues = gateIssues + (missingMetaLocs.length ? 1 : 0) + (uncoveredCount > 0 ? 1 : 0);
  tabBar = tabs([
    {
      id: 'usage', tabId: 'agy-tab-usage', controls: 'agy-panel-usage', label: t('Users & model costs'),
      count: usersList.length,
      title: accountsList.length ? t('{p} people and {s} service accounts', { p: fmt.int(usersList.length), s: fmt.int(accountsList.length) }) : null,
    },
    {
      id: 'groups', tabId: 'agy-tab-groups', controls: 'agy-panel-groups', label: t('Groups'),
      count: groupsSum.total > 0 ? groupsSum.total : null,
      tone: groupsSum.blocked > 0 ? 'danger' : '',
    },
    { id: 'projects', tabId: 'agy-tab-projects', controls: 'agy-panel-projects', label: t('Project caps') },
    {
      id: 'review', tabId: 'agy-tab-review', controls: 'agy-panel-review', label: t('Review & access'),
      count: reviewTotal(), tone: reviewTone(),
    },
    { id: 'report', tabId: 'agy-tab-report', controls: 'agy-panel-report', label: t('Monthly report') },
    {
      id: 'operations', tabId: 'agy-tab-operations', controls: 'agy-panel-operations', label: t('Policy & operations'),
      count: opsIssues > 0 ? opsIssues : null, tone: opsIssues > 0 ? 'warning' : '',
    },
  ], activeTab, syncTabs);
  tabBar.classList.add('agy-tabs');
  syncTabs(activeTab);

  body.append(tabBar, panels.usage, panels.groups, panels.projects, panels.review, panels.report, panels.operations);
}

function groupPolicyRows(policy) {
  return [
    policy.groupResolution ? [t('People in several groups'), policy.groupResolution === 'strictest' ? badge(resolutionText(policy), 'warning', { size: 'sm' }) : resolutionText(policy)] : null,
    Array.isArray(policy.userWarningThresholds) && policy.userWarningThresholds.length ? [t('Warning levels (%)'), policy.userWarningThresholds.map((n) => fmt.int(n)).join(', ')] : null,
  ];
}

function flattenUserModels(users) {
  const out = [];
  (users || []).forEach((u) => {
    const models = Array.isArray(u.byModel) ? u.byModel : [];
    const totalCost = models.reduce((acc, m) => acc + (isNum(m.cost) ? m.cost : 0), 0);
    models.forEach((m) => {
      const share = isNum(m.costShare) ? m.costShare : (isNum(m.cost) && totalCost > 0 ? m.cost / totalCost : null);
      out.push({
        uid: u.uid,
        email: u.email,
        model: m.model,
        requests: m.requests,
        promptTokens: m.promptTokens,
        cachedTokens: m.cachedTokens,
        outputTokens: m.outputTokens,
        tokens: m.tokens,
        cost: m.cost,
        costPartial: m.costPartial,
        costBasis: m.costBasis,
        quotaWaived: m.quotaWaived,
        quotaBreakdown: m.quotaBreakdown,
        includedRequests: m.includedRequests,
        includedTokens: m.includedTokens,
        includedListValue: m.includedListValue,
        includedBilledCost: m.includedBilledCost,
        includedWaivedCost: m.includedWaivedCost,
        overageRequests: m.overageRequests,
        overageTokens: m.overageTokens,
        overageListValue: m.overageListValue,
        overageCost: m.overageCost,
        costShare: share,
        credit: m.credit,
        failedRequests: m.failedRequests,
        providerMetering: m.providerMetering,
      });
    });
  });
  return out;
}

function capDrawerRange(policy) {
  if (!policy || !policy.windowStart) return null;
  const tz = policy.resetTimezone || getTimezone();
  const start = isoDateInZone(policy.windowStart, tz);
  if (!start) return null;
  const endRaw = isoDateInZone(policy.windowEnd, tz) || today();
  const end = endRaw && endRaw >= start ? endRaw : start;
  return { start, end, key: 'cap', scope: 'antigravity' };
}

function userModelBreakdownTable(ctx, allRows, { state, onFilter, ccy, showCreditTag, exportName, drawerRange = null }) {
  const emails = Array.from(new Set(allRows.map((r) => r.email).filter(Boolean))).sort();
  const models = Array.from(new Set(allRows.map((r) => r.model).filter(Boolean))).sort();
  if (state.user !== 'all' && !emails.includes(state.user)) state.user = 'all';
  if (state.model !== 'all' && !models.includes(state.model)) state.model = 'all';
  const rows = allRows.filter((r) => (state.user === 'all' || r.email === state.user)
    && (state.model === 'all' || r.model === state.model));
  const toolbar = h('div', { class: 'row wrap' },
    selectInput(
      [{ value: 'all', label: t('All users') }, ...emails.map((em) => ({ value: em, label: em }))],
      state.user, (v) => { state.user = v; onFilter(); }, { 'aria-label': t('Filter by user') }),
    selectInput(
      [{ value: 'all', label: t('All models') }, ...models.map((m) => ({ value: m, label: m }))],
      state.model, (v) => { state.model = v; onFilter(); }, { 'aria-label': t('Filter by model') }));
  return h('div', null,
    filteredCostSummary(rows, ccy),
    dataTable({
      columns: [
        { key: 'email', label: t('User'), render: (r) => userCell(r.email) },
        {
          key: 'model',
          label: t('Model'),
          render: (r) => h('div', { class: 'row wrap' },
            h('span', { class: 'cell-mono' }, r.model || DASH),
            showCreditTag && r.credit === false ? badge(t('Paid model'), 'warning', { size: 'sm' }) : null),
          value: (r) => r.model || '',
          csv: (r) => r.model || '',
        },
        { key: 'requests', label: t('Requests'), align: 'num', format: fmt.int },
        { key: 'promptTokens', label: t('Input tokens'), align: 'num', format: fmt.compact, csv: (r) => r.promptTokens },
        { key: 'cachedTokens', label: t('From cache'), align: 'num', format: fmt.compact, csv: (r) => r.cachedTokens },
        { key: 'outputTokens', label: t('Output tokens'), align: 'num', format: fmt.compact, csv: (r) => r.outputTokens },
        { key: 'tokens', label: t('Total tokens'), align: 'num', render: (r) => h('span', { class: 'fw-600' }, fmt.compact(r.tokens)), value: (r) => r.tokens, csv: (r) => r.tokens },
        {
          key: 'cost',
          label: t('Estimated cost'),
          align: 'num',
          render: (r) => quotaCostCell(r, ccy, { showSub: true, costField: 'cost' }),
          value: (r) => r.cost,
          csv: (r) => (isNum(r.cost) ? r.cost : ''),
        },
        {
          key: 'costShare',
          label: t('Cost share'),
          align: 'num',
          render: (r) => costShareCell(r.costShare),
          value: (r) => r.costShare,
          csv: (r) => (isNum(r.costShare) ? r.costShare : ''),
        },
        ...meteringColumns(rows),
      ],
      rows,
      pageSize: 15,
      exportName,
      initialSort: { key: 'cost', dir: 'desc' },
      toolbar,
      emptyText: t('No per-user model usage was recorded in this window.'),
      onRowClick: (r) => r.uid && openUserDrawer(r.uid, { email: r.email, range: drawerRange, scope: 'antigravity', onChanged: () => ctx.rerender() }),
    }));
}

/* ------------------------------------------------------------------ monthly usage report (chargeback) */

function monthOptions() {
  return availableMonthsFor('antigravity');
}

function billingReportCard(ctx) {
  let months = monthOptions();
  const state = { month: months[0] || '', credit: true, view: 'user', user: 'all', model: 'all' };
  let lastRes = null;
  const host = h('div');
  const buildMonthItems = (list) => {
    const curYm = today().slice(0, 7);
    return list.map((m) => {
      const mr = monthRange(m);
      const isCur = m === curYm;
      return {
        value: m,
        label: m,
        shortLabel: isCur ? `${m} (${t('Month to date')})` : m,
        desc: mr ? fmt.dateRange(mr.start, mr.end) : null,
        tag: isCur ? t('In progress') : null,
        tagTone: isCur ? 'accent' : null,
      };
    });
  };
  const monthSel = dropdownSelect({
    items: buildMonthItems(months),
    value: state.month,
    onChange: (v) => { state.month = v; refresh(); },
    iconName: 'calendar',
    ariaLabel: t('Month'),
    compact: true,
    align: 'end',
  });
  const unsubReportMonths = on('availableMonths', () => {
    months = monthOptions();
    if (state.month && !months.includes(state.month) && months.length) months = [state.month, ...months];
    else if (!state.month && months.length) state.month = months[0];
    monthSel.setOptions({ items: buildMonthItems(months) }, state.month);
  });
  if (ctx.signal) ctx.signal.addEventListener('abort', () => unsubReportMonths(), { once: true });
  const creditSeg = segmented([{ value: 'yes', label: t('Deduct credit') }, { value: 'no', label: t('Full amount') }], 'yes', (v) => { state.credit = v === 'yes'; renderBody(); });
  const viewSeg = segmented([{ value: 'user', label: t('By user') }, { value: 'models', label: t('By user & model') }], 'user', (v) => { state.view = v; renderBody(); }, { label: t('View by') });
  const out = card({
    title: t('Monthly usage report'),
    subtitle: t('Per-person Antigravity tokens and cost for chargeback'),
    actions: h('div', { class: 'row wrap' }, monthSel, viewSeg, creditSeg),
    flush: true,
    body: host,
  });
  function renderBody() {
    if (!lastRes) return;
    const r = lastRes.data || {};
    const ccy = r.currency || 'USD';
    const rows = r.users || [];
    const notice = warningsNotice(lastRes.meta && lastRes.meta.warnings);
    const amount = (u) => (state.credit ? u.chargeable : u.cost);
    const creditCaps = r.capModel === 'credit_budget';
    const ym = r.month || state.month;
    const mr = monthRange(ym);
    const reportRange = mr ? { ...mr, key: `month:${ym}`, scope: 'antigravity' } : null;
    let content;
    if (!rows.length) {
      const prev = state.month === months[0] && months[1] ? months[1] : null;
      content = emptyState({
        icon: 'file-text', compact: true,
        title: t('No Antigravity usage in {month}', { month: ym }),
        body: t('Usage appears when Antigravity for organizations writes its inference log with Metadata logging turned on.'),
        action: prev ? button({
          label: t('View {month} report', { month: prev }), size: 'sm', variant: 'primary',
          onClick: () => {
            state.month = prev;
            monthSel.setValue(prev);
            refresh();
          },
        }) : null,
      });
    } else if (state.view === 'models') {
      content = userModelBreakdownTable(ctx, flattenUserModels(rows), {
        state,
        onFilter: renderBody,
        ccy,
        showCreditTag: creditCaps,
        exportName: `antigravity-usage-${ym}-by-model`,
        drawerRange: reportRange,
      });
    } else {
      content = dataTable({
        columns: creditCaps ? [
          { key: 'email', label: t('User'), render: (u) => identityCell(u) },
          {
            key: 'models', label: t('Models & cost'), sortable: false,
            render: (u) => modelCostCell(u.byModel, 'USD'),
            csv: (u) => (u.byModel || []).map((m) => `${m.model}:${isNum(m.cost) ? m.cost : m.tokens}`).join('|'),
          },
          { key: 'requests', label: t('Requests'), align: 'num', format: fmt.int },
          { key: 'tokens', label: t('Tokens'), align: 'num', format: fmt.compact, csv: (u) => u.tokens },
          { key: 'gemini', label: t('Gemini'), align: 'num', render: (u) => usd(u.gemini), value: (u) => u.gemini },
          { key: 'other', label: t('Claude and other models'), align: 'num', render: (u) => usd(u.other), value: (u) => u.other },
          { key: 'credit', label: t('Free credit'), align: 'num', render: (u) => (state.credit ? usd(u.credit) : h('span', { class: 'text-muted' }, DASH)), value: (u) => (state.credit ? u.credit : null) },
          { key: 'chargeable', label: state.credit ? t('Amount to charge') : t('Cost'), align: 'num', render: (u) => withMetering(h('span', { class: 'fw-600', title: u.costPartial ? t('Some models have no unit price') : null }, usd(amount(u)), u.costPartial ? ' *' : ''), u), value: (u) => amount(u) },
          { key: 'budget', label: t('Paid budget'), align: 'num', render: (u) => budgetText(u.budget), value: (u) => u.budget, csv: (u) => (isNum(u.budget) ? u.budget : '') },
          ...meteringColumns(rows, { exportOnly: true }),
        ] : [
          { key: 'email', label: t('User'), render: (u) => identityCell(u) },
          {
            key: 'models', label: t('Models & cost'), sortable: false,
            render: (u) => modelCostCell(u.byModel, ccy),
            csv: (u) => (u.byModel || []).map((m) => `${m.model}:${isNum(m.cost) ? m.cost : m.tokens}`).join('|'),
          },
          { key: 'requests', label: t('Requests'), align: 'num', format: fmt.int },
          { key: 'promptTokens', label: t('Input tokens'), align: 'num', format: fmt.compact, csv: (u) => u.promptTokens },
          { key: 'cachedTokens', label: t('From cache'), align: 'num', format: fmt.compact, csv: (u) => u.cachedTokens },
          { key: 'outputTokens', label: t('Output tokens'), align: 'num', format: fmt.compact, csv: (u) => u.outputTokens },
          { key: 'cost', label: t('Cost'), align: 'num', render: (u) => withMetering(h('span', { title: u.costPartial ? t('Some models have no unit price') : null }, money(u.cost, ccy), u.costPartial ? ' *' : ''), u), value: (u) => u.cost },
          { key: 'credit', label: t('Credit'), align: 'num', render: (u) => (state.credit ? money(u.credit, ccy) : h('span', { class: 'text-muted' }, DASH)), value: (u) => (state.credit ? u.credit : null) },
          { key: 'chargeable', label: state.credit ? t('Amount to charge') : t('Cost'), align: 'num', render: (u) => h('span', { class: 'fw-600' }, money(amount(u), ccy)), value: (u) => amount(u) },
          ...meteringColumns(rows, { exportOnly: true }),
        ],
        rows, pageSize: 10, searchable: rows.length > 10, exportName: `antigravity-usage-${ym}`,
        initialSort: { key: 'chargeable', dir: 'desc' },
        onRowClick: (u) => u.uid && openUserDrawer(u.uid, { email: u.email, range: reportRange, onChanged: () => ctx.rerender() }),
      });
    }
    const totals = r.totals || {};
    const foot = h('div', { class: 'card-body stack-sm' },
      h('div', { class: 'row wrap' },
        h('span', { class: 'fw-600' }, t('Total {v}', { v: money(state.credit ? totals.chargeable : totals.cost, ccy) })),
        h('span', { class: 'text-muted' }, t('{n} people \u00b7 {month} ({tz})', { n: fmt.int(rows.length), month: r.month || state.month, tz: r.timezone || '' })),
        r.complete === false ? badge(t('Month in progress'), 'warning', { size: 'sm' }) : null,
        costBasisBadge(r.costBasis), meteringLine(totals)),
      h('p', { class: 'muted' }, t('Tokens are what Google logged for each call (businessaicode.googleapis.com/inference_response). Cost = tokens x unit price of each model; prompt tokens served from cache use the cache price. Google bills the project, not people, so this is how the project\'s usage is divided between people.')),
      creditCaps
        ? h('p', { class: 'muted' }, t('Free credit: {w} per person per week ({m} a month / 4), for Gemini models only; unused credit does not carry over. Claude is always paid. Amount to charge = Claude + Gemini beyond the weekly free share. Google bills the project and applies the credit as a shared pool, so the invoice can be lower than the sum.', { w: usd(r.creditPerWeek), m: usd(r.creditPerUserMonthUsd) }))
        : (state.credit ? h('p', { class: 'muted' }, t('Credit: {v} per person per month (Gemini Enterprise Antigravity credit, Settings > Governance).', { v: money(r.creditPerUser, ccy) })) : null));
    mount(host, notice ? h('div', { class: 'card-body flush-top' }, notice) : null, content, foot);
  }
  const nextSignal = createScopedReloadSignal(ctx.signal);
  function refresh() {
    const signal = nextSignal();
    load(host, () => api.get('/api/v1/governance/antigravity/billing-report', { month: state.month }, { signal }), (res) => {
      lastRes = res;
      renderBody();
    }, { skeletonKind: 'table', signal });
  }
  refresh();
  return out;
}

/* ------------------------------------------------------------------ enforcement mode and runs */

function enfItem(label, value, sub) {
  return h('div', { class: 'enf-item' },
    h('span', { class: 'enf-label' }, label),
    h('span', { class: 'enf-value' }, value),
    sub ? h('span', { class: 'enf-sub' }, sub) : null);
}

function runSummary(run) {
  const who = TRIGGER_LABELS[run.trigger] ? t(TRIGGER_LABELS[run.trigger]) : (run.trigger || DASH);
  const counts = t('{b} suspended \u00b7 {r} restored \u00b7 {d} blocked by rules \u00b7 {q} awaiting review', { b: fmt.int(run.blocked), r: fmt.int(run.restored), d: fmt.int(run.disallowed), q: fmt.int(run.review) });
  return `${who} \u00b7 ${t(statusLabel(run.result))} \u00b7 ${counts}`;
}

function statusLabel(result) {
  return { success: 'Success', partial: 'Partial', failed: 'Failed', aborted: 'Aborted', dry_run: 'Dry run' }[result] || result || DASH;
}

async function setMode(ctx, next, realtime = false) {
  const autoMsg = realtime
    ? t('Users already over their cap are evaluated right away, and new over-cap usage triggers suspension automatically as soon as usage logs arrive (IAM takes a few minutes to apply). Access returns automatically when the period resets. Exception rules and safety gates still apply.')
    : t('Users already over their cap are evaluated right away, and every enforcement run suspends over-cap users until the settlement period resets. Exception rules and safety gates still apply.');
  const plainConfirm = () => confirmDialog({
    title: next === 'auto' ? t('Turn on automatic suspension') : t('Switch to manual review'),
    message: next === 'auto'
      ? autoMsg
      : t('Enforcement runs will no longer suspend people by the default caps: whoever is over a cap waits in the review queue. Caps whose own action is Block keep suspending. Suspensions still end when the period resets.'),
    confirmLabel: next === 'auto' ? t('Turn on') : t('Switch'),
    tone: next === 'auto' ? 'danger' : 'primary',
  });
  try {
    const res = await saveGovernance({ enforcement_mode: next }, { plainConfirm, intro: autoMsg, title: t('Turn on automatic suspension') });
    if (!res) { ctx.rerender(); return; }
    const run = res && res.data && res.data.enforcement;
    const note = enforcementRunNote(run);
    toast({
      title: next === 'auto' ? t('Automatic suspension is on') : t('Manual review is on'),
      text: note,
      tone: run && run.error ? 'warning' : 'success',
      timeout: note ? 9000 : 4800,
    });
    scheduleJobRefresh(ctx, run);
  } catch (err) {
    toast(writeErrorToast(err, t('Save failed')));
  }
  ctx.rerender();
}

async function runEnforce(ctx, s, dry, btn, hooks) {
  const mode = (s.policy || {}).enforcementMode || 'manual';
  const known = (hooks && hooks.enforcement) || {};
  const backend = backendOf(s) || known.backend || 'iam_deny';
  const changes = mode === 'auto' && backend !== 'notify_only';
  if (!dry) {
    let message;
    if (mode !== 'auto') message = t('Manual review mode: nobody is suspended by this run. Suspensions whose period ended are restored and exception rules are applied; users over their cap stay in the review queue.');
    else if (backend === 'iam_deny') message = t('People over their limits are added to the deny policy at every attachment point until the settlement period resets, people whose suspension ended are removed from it and exception rules are applied. Changes take a few minutes to take effect.');
    else if (backend === 'notify_only') message = t('Notify only: no access is changed. The run records and notifies what it would do.');
    else message = t('IAM bindings are changed in one atomic update: users over their cap are suspended until the settlement period resets, suspensions whose period ended are restored and exception rules are applied. Users that are not enforceable are never modified.');
    const ok = await confirmDialog({
      title: t('Run enforcement now'),
      message: known.job && known.job.configured ? `${message} ${t('The enforcement job applies the changes with its own service account.')}` : message,
      confirmLabel: t('Run now'),
      tone: changes ? 'danger' : 'primary',
      requireText: changes ? 'APPLY' : null,
    });
    if (!ok) return;
  }
  setBusy(btn, true, dry ? t('Simulating') : t('Applying'));
  try {
    const res = await patiently(api.post('/api/v1/governance/antigravity/enforce', dry ? { dryRun: true } : {}));
    setBusy(btn, false);
    const r = res.data || {};
    // With an enforcement job the request only starts an execution; the job applies the changes.
    if (r.triggered) jobStarted(ctx, r, hooks);
    else showResult(ctx, r, backend);
  } catch (err) {
    setBusy(btn, false);
    toast(writeErrorToast(err, dry ? t('Dry run failed') : t('Enforcement failed')));
  }
}

/** The numbers of a run count people; service accounts that were part of it are named. */
function accountRunNote(a) {
  const parts = [[t('Suspended'), (a || {}).suspended], [t('Blocked'), (a || {}).blocked], [t('Restored'), (a || {}).restored], [t('Awaiting review'), (a || {}).review]]
    .filter(([, list]) => (list || []).length).map(([label, list]) => `${label}: ${list.join(', ')}`);
  return parts.length ? banner({ tone: 'warning', title: t('Service accounts'), text: parts.join(' \u00b7 ') }) : null;
}

function showResult(ctx, r, backend) {
  const plan = r.plan || {};
  const changes = r.changes || [];
  const applied = changes.filter((c) => c.status === 'applied').length;
  const statBox = (label, value, sub) => h('div', { class: 'stat' }, h('span', { class: 'stat-label' }, label), h('span', { class: 'stat-value' }, fmt.int(value)), sub ? h('span', { class: 'stat-sub' }, sub) : null);
  const m = openModal({
    title: r.mode === 'apply' ? t('Enforcement result') : t('Dry run result'),
    subtitle: r.executed ? t('{n} IAM changes applied', { n: applied }) : t('No IAM changes were made'),
    wide: true,
    body: (el) => append(el, [
      plan.aborted ? banner({ tone: 'danger', title: t('Run aborted by safety gate'), text: abortReasonText(plan.abortReason) }) : null,
      h('div', { class: 'stat-row' },
        statBox(t('Suspend'), (plan.block || []).length),
        statBox(t('Restore'), (plan.restore || []).length, plan.withheldRestores ? t('Withheld (G3)') : null),
        statBox(t('Block (rule)'), (plan.disallow || []).length),
        statBox(t('Awaiting review'), (plan.review || []).length),
        statBox(t('Manual action'), (plan.manual || []).length)),
      accountRunNote(r.serviceAccounts),
      gateList(r.gates, backend),
      changes.length ? dataTable({
        columns: [
          { key: 'email', label: t('User'), render: (c) => userCell(c.email) },
          { key: 'action', label: t('Action'), render: (c) => statusBadge(c.action, { size: 'sm' }) },
          { key: 'status', label: t('Status'), render: (c) => statusBadge(c.status, { size: 'sm' }) },
          { key: 'message', label: t('Detail'), wrap: true, render: (c) => h('span', { class: 'cell-sub' }, serverText(c.message)) },
        ],
        rows: changes, searchable: false, pageSize: 8,
      }) : h('p', { class: 'muted' }, (plan.review || []).length ? t('No IAM change is needed. Users over their cap are waiting in the review queue.') : t('No user requires a change for the current policy.')),
      h('div', { class: 'row wrap muted' },
        r.auditLogged ? badge(t('Recorded in audit log'), 'success', { size: 'sm', dot: true }) : badge(t('Audit log not written'), 'warning', { size: 'sm', dot: true }),
        r.webhookSent ? badge(t('Webhook notified'), 'info', { size: 'sm' }) : null),
    ]),
    footer: (el) => append(el, [button({ label: t('Close'), variant: 'primary', onClick: () => m.close() })]),
    onClose: () => { if (r.mode === 'apply') ctx.rerender(); },
  });
}

/* ------------------------------------------------------------------ enforcement method, deny policy and job */

function backendOf(s) {
  const e = (s && s.enforcement) || {};
  const p = (s && s.policy) || {};
  return e.backend || p.enforcementBackend || null;
}

function backendLabel(backend) {
  switch (backend) {
    case 'iam_deny': return t('IAM deny policy');
    case 'notify_only': return t('Notify only');
    default: return backend ? String(backend) : DASH;
  }
}

function backendSub(backend) {
  switch (backend) {
    case 'iam_deny': return t('Suspended people are listed in a deny policy, which also stops access through groups and inherited roles.');
    case 'notify_only': return t('Runs plan and notify only; nobody loses access.');
    default: return null;
  }
}

function attachmentLabel(a) {
  if (a === 'organization') return t('Organization');
  if (a === 'folder') return t('Folder');
  if (a === 'auto') return t('Organization (automatic)');
  if (a === 'scope') return t('The folders or organization of the workspace scope');
  if (a === 'projects') return t('Every workspace project');
  return a ? String(a) : DASH;
}

/** Last path segment of a resource name or of an object's name (executions, operations, jobs). */
function shortName(v) {
  const s = String((v && typeof v === 'object' ? v.name : v) || '');
  return s.slice(s.lastIndexOf('/') + 1) || s;
}

/** Attachment point without the service prefix: cloudresourcemanager.googleapis.com/projects/p -> projects/p. */
function attachmentText(v) {
  let s = String(v || '');
  if (/%2F/i.test(s)) {
    try { s = decodeURIComponent(s); } catch (e) { /* shown as received */ }
  }
  return s.replace(/^(?:\/\/)?cloudresourcemanager\.googleapis\.com\//, '');
}

function capacityRatio(a) {
  if (isNum(a.ratio)) return a.ratio;
  return isNum(a.count) && isNum(a.limit) && a.limit > 0 ? a.count / a.limit : null;
}

function capacityCell(a) {
  const ratio = capacityRatio(a);
  if (!isNum(a.count) && !isNum(ratio)) return h('span', { class: 'text-muted' }, DASH);
  const tone = ratio >= 1 ? 'danger' : ratio >= 0.8 ? 'warning' : 'success';
  const text = isNum(a.limit) ? t('{n} of {limit}', { n: fmt.int(a.count), limit: fmt.int(a.limit) }) : fmt.int(a.count);
  return h('div', { class: 'rt-budget-bar' }, progress(Math.min(1, isNum(ratio) ? ratio : 0), tone), h('span', { class: 'tabular nowrap' }, text));
}

function attachmentState(a) {
  const ratio = capacityRatio(a);
  const out = [];
  if (a.exists === false) out.push(badge(t('No deny policy'), 'neutral', { size: 'sm' }));
  if (a.foreign) {
    out.push(badge(t('Changed outside the dashboard'), 'warning', {
      size: 'sm', title: t('This deny policy has content that the dashboard did not write, so the dashboard does not change it. Review it in Google Cloud IAM.'),
    }));
  }
  if (isNum(ratio) && ratio >= 1) out.push(badge(t('At the limit'), 'danger', { size: 'sm' }));
  else if (isNum(ratio) && ratio >= 0.8) out.push(badge(t('Near the limit'), 'warning', { size: 'sm' }));
  if (!out.length && !a.error) out.push(badge(t('Within the limit'), 'success', { size: 'sm' }));
  return h('div', { class: 'chips' }, out);
}

/**
 * Sentence for an error code of the enforcement status (GcpError kinds of gcp.py, invalid_response, internal and
 * internal_error); a code without a sentence goes through serverText.
 */
function gcpErrorText(code) {
  switch (code) {
    case 'denied':
    case 'access_denied':
    case 'permission_denied':
      return t('Access was denied for the service identity. Check the IAM roles of the runtime service account.');
    case 'not_found': return t('The resource was not found.');
    case 'credentials':
    case 'credentials_unavailable':
      return t('Google Cloud credentials are unavailable.');
    case 'timeout': return t('The request timed out.');
    case 'unavailable':
    case 'upstream_unavailable':
    case 'network':
      return t('The service is temporarily unavailable.');
    case 'invalid':
    case 'http':
      return t('The request was rejected by the service.');
    case 'conflict':
    case 'precondition':
      return t('The request conflicts with the current state. Reload and try again.');
    case 'invalid_response':
    case 'internal':
    case 'internal_error':
      return t('The data could not be processed.');
    default: return serverText(code);
  }
}

function denyErrorText(code) {
  switch (code) {
    case 'denied':
    case 'access_denied':
    case 'permission_denied':
      return t('Access denied. Grant the dashboard service account Deny Reviewer (roles/iam.denyReviewer) on the organization.');
    case 'not_found': return t('The attachment point was not found.');
    default: return gcpErrorText(code);
  }
}

function executionBadge(x) {
  const raw = String((x && x.state) || '').toUpperCase().replace(/^EXECUTION_/, '');
  let key = raw;
  if ((!key || key === 'UNKNOWN') && x) {
    if (x.runningCount > 0) key = 'RUNNING';
    else if (x.failedCount > 0) key = 'FAILED';
    else if (x.cancelledCount > 0) key = 'CANCELLED';
    else if (x.succeededCount > 0) key = 'SUCCEEDED';
  }
  if (['RUNNING', 'PENDING', 'STARTED', 'IN_PROGRESS', 'QUEUED'].includes(key)) return badge(t('Running'), 'info', { dot: true, size: 'sm' });
  if (['SUCCEEDED', 'SUCCESS', 'COMPLETED', 'DONE'].includes(key)) return badge(t('Succeeded'), 'success', { dot: true, size: 'sm' });
  if (['FAILED', 'ERROR'].includes(key)) return badge(t('Failed'), 'danger', { dot: true, size: 'sm' });
  if (['CANCELLED', 'CANCELED', 'CANCELLING'].includes(key)) return badge(t('Cancelled'), 'warning', { dot: true, size: 'sm' });
  return badge(!raw || raw === 'UNKNOWN' ? t('Unknown') : raw, 'neutral', { size: 'sm' });
}

function executionSub(x) {
  const parts = [shortName(x.name)].filter(Boolean);
  const started = x.startTime || x.createTime;
  if (started) parts.push(t('Started {when}', { when: fmt.relative(started) }));
  if (x.completionTime) parts.push(t('Finished {time}', { time: fmt.dateTime(x.completionTime) }));
  if (isNum(x.succeededCount) && x.succeededCount > 0) parts.push(t('{n} succeeded', { n: fmt.int(x.succeededCount) }));
  if (isNum(x.failedCount) && x.failedCount > 0) parts.push(t('{n} failed', { n: fmt.int(x.failedCount) }));
  if (isNum(x.cancelledCount) && x.cancelledCount > 0) parts.push(t('{n} cancelled', { n: fmt.int(x.cancelledCount) }));
  if (isNum(x.runningCount) && x.runningCount > 0) parts.push(t('{n} running', { n: fmt.int(x.runningCount) }));
  return parts.join(' \u00b7 ');
}

/** Google's state of a spend cap (spendCap.outputState, else the requested inputState). */
function spendCapState(r) {
  if (r.exists === false) return badge(t('Not created yet'), 'neutral', { size: 'sm' });
  switch (r.outputState || r.inputState) {
    case 'CONFIGURED': return badge(t('Configured'), 'success', { size: 'sm' });
    case 'ENFORCED': return badge(t('Usage paused'), 'danger', { dot: true, size: 'sm' });
    case 'AWAITING_NEXT_PERIOD': return badge(t('Lifted until next month'), 'info', { size: 'sm' });
    default: {
      const s = r.outputState || r.inputState;
      return s && s !== 'STATE_UNSPECIFIED' ? badge(String(s), 'neutral', { size: 'sm' }) : h('span', { class: 'text-muted' }, DASH);
    }
  }
}

/**
 * Spend cap rows of the enforcement status: {items: [...]}, or the spend caps status of services/caps_budgets.py
 * ({desired: {project: amount}, caps: {project: cap}, currency}).
 */
function spendCapItems(sc) {
  if (Array.isArray(sc.items)) return sc.items.filter((x) => x && typeof x === 'object');
  const caps = sc.caps && typeof sc.caps === 'object' && !Array.isArray(sc.caps) ? sc.caps : {};
  const desired = sc.desired && typeof sc.desired === 'object' && !Array.isArray(sc.desired) ? sc.desired : {};
  return [...new Set([...Object.keys(desired), ...Object.keys(caps)])].sort().map((project) => {
    const c = caps[project] && typeof caps[project] === 'object' ? caps[project] : null;
    if (!c) return { project, amount: isNum(desired[project]) ? desired[project] : null, currency: 'USD', exists: false };
    return { project, amount: isNum(c.amount) ? c.amount : null, currency: c.currency || sc.currency || 'USD', inputState: c.inputState || null, outputState: c.outputState || null };
  });
}

function denySection(e) {
  const deny = e.deny;
  if (!deny) {
    return e.backend === 'iam_deny' ? h('p', { class: 'muted' }, t('The deny policy state is not available yet.')) : null;
  }
  const rows = Array.isArray(deny.attachments) ? deny.attachments.filter(Boolean) : [];
  return h('div', { class: 'stack-sm' },
    deny.readable === false ? banner({
      tone: 'warning', title: t('Deny policies could not be read'),
      text: t('Grant the dashboard service account Deny Reviewer (roles/iam.denyReviewer) on the organization to show the deny policy state here.'),
    }) : null,
    rows.length ? dataTable({
      title: t('Attachment points'),
      searchable: rows.length > 8, pageSize: 8,
      columns: [
        { key: 'attachment', label: t('Attachment point'), render: (a) => h('span', { class: 'cell-mono truncate', title: attachmentText(a.attachment) }, attachmentText(a.attachment)), value: (a) => attachmentText(a.attachment) },
        { key: 'count', label: t('People listed'), width: '240px', value: (a) => capacityRatio(a), render: capacityCell, csv: (a) => (isNum(a.count) ? a.count : '') },
        { key: 'state', label: t('State'), sortable: false, render: attachmentState, csv: (a) => (a.foreign ? 'foreign' : '') },
        { key: 'error', label: t('Detail'), sortable: false, wrap: true, render: (a) => (a.error ? h('span', { class: 'cell-sub text-danger' }, denyErrorText(a.error)) : h('span', { class: 'text-muted' }, DASH)), csv: (a) => a.error || '' },
      ],
      rows,
    }) : h('p', { class: 'muted' }, t('No attachment point yet. Save a workspace scope and run enforcement once.')));
}

function spendCapSection(sc) {
  if (!sc || typeof sc !== 'object') return null;
  if (sc.enabled === false) {
    return h('p', { class: 'muted' }, t('Google spend caps are off. Turn them on in Settings > Governance policy > Enforcement to apply project hard caps.'));
  }
  const items = spendCapItems(sc);
  let notice = null;
  if (sc.accountConfigured === false) {
    notice = banner({ tone: 'warning', title: t('The billing account ID is missing'), text: t('Spend caps are set on the billing account. Enter its ID in Settings > Workspace and data sources > Google Cloud workspace.') });
  } else if (sc.ok === false || sc.error) {
    notice = banner({ tone: 'warning', title: t('Spend caps could not be read'), text: sc.error ? serverText(sc.error) : null });
  }
  // Viewers get the on/off state only: the caps name the billing account and the projects (server viewer view).
  if (sc.adminOnly) return h('div', { class: 'stack-sm' }, notice, h('p', { class: 'muted' }, t('Only administrators see the project spend caps.')));
  return h('div', { class: 'stack-sm' },
    notice,
    items.length ? dataTable({
      title: t('Project spend caps'), searchable: false, pageSize: 8,
      columns: [
        { key: 'project', label: t('Project'), render: (r) => h('span', { class: 'cell-mono' }, r.project || DASH) },
        { key: 'amount', label: t('Monthly cap'), align: 'num', render: (r) => (isNum(r.amount) ? fmt.currency(r.amount, r.currency || 'USD') : DASH), value: (r) => r.amount },
        { key: 'outputState', label: t('Google state'), render: spendCapState, value: (r) => r.outputState || r.inputState || '' },
      ],
      rows: items,
    }) : h('p', { class: 'muted' }, t('No project has a hard cap. Set one in Chargeback > Monthly budgets.')),
    items.length ? h('p', { class: 'muted' }, t('Change the amounts or lift a paused cap in Chargeback > Monthly budgets.')) : null);
}

const COVERAGE_REASON_LABELS = {
  dev_tools_enabled: 'Antigravity Dev Tools enabled',
  dev_tools_disabled: 'Antigravity Dev Tools not enabled',
  api_disabled: 'Discovery Engine API disabled',
  discovery_api_disabled: 'Discovery Engine API disabled',
  inference_logs: 'Inference logs detected',
  permission_denied: 'Missing IAM permission',
};

function openVertexLoggingFixModal(ctx, items, onDone) {
  const apiDisabled = items.filter((r) => r.status === 'api_disabled');
  const denied = items.filter((r) => r.status !== 'api_disabled');
  const combinedCmd = items.map((r) => r.command).filter(Boolean).join('\n');
  const m = openModal({
    title: t('Vertex AI inference logging setup'),
    subtitle: denied.length
      ? t('GCP security blocks the control plane service account from changing Vertex logging on projects where it lacks roles/aiplatform.admin.')
      : t('Vertex AI API (aiplatform.googleapis.com) is currently disabled on the selected project(s).'),
    wide: true,
    body: (el) => append(el, [
      denied.length ? banner({
        tone: 'warning',
        title: t('Manual 1-time grant required ({projects})', { projects: denied.map((r) => r.project).join(', ') }),
        text: t('Run the quiet command below once in Cloud Shell as a Project Owner to grant roles/aiplatform.admin and enable Vertex inference logging.'),
      }) : null,
      apiDisabled.length ? banner({
        tone: 'info',
        title: t('Vertex AI API not enabled ({projects})', { projects: apiDisabled.map((r) => r.project).join(', ') }),
        text: t('If Gemini Platform is unused in this project you can safely leave it disabled. To track Gemini Platform tokens here, run the command below.'),
      }) : null,
      combinedCmd ? codeBlock(combinedCmd, { copy: true, wrap: false }) : null,
    ]),
    footer: (el) => append(el, [
      button({
        label: t('Re-check coverage'),
        icon: 'refresh',
        onClick: () => {
          m.close();
          if (onDone) onDone();
        },
      }),
      button({ label: t('Close'), variant: 'primary', onClick: () => m.close() }),
    ]),
  });
}

async function runEnableVertexLogging(ctx, btn, projects, onDone) {
  if (!requireAdmin(t('Enable Vertex logging'))) return;
  setBusy(btn, true, t('Enabling'));
  try {
    const res = await patiently(api.post('/api/v1/governance/antigravity/vertex-logging/enable', { projects }));
    const d = (res && res.data) || {};
    const results = Array.isArray(d.results) ? d.results : [];
    const okCount = (d.enabledCount || 0) + (d.alreadyEnabledCount || 0);
    const failed = results.filter((r) => r.status !== 'enabled' && r.status !== 'already_enabled');
    if (okCount > 0) {
      toast({
        title: t('Vertex logging enabled'),
        text: failed.length
          ? t('{ok} project(s) enabled; {fail} require manual setup.', { ok: fmt.int(okCount), fail: fmt.int(failed.length) })
          : t('{n} project(s) enabled. Token logs appear within a few minutes.', { n: fmt.int(okCount) }),
        tone: failed.length ? 'warning' : 'success',
        timeout: 7000,
      });
      if (onDone) onDone();
    }
    if (failed.length) {
      openVertexLoggingFixModal(ctx, failed, onDone);
    }
  } catch (err) {
    toast(writeErrorToast(err, t('Could not enable Vertex logging'), { timeout: 8000 }));
  } finally {
    setBusy(btn, false);
  }
}

function projectCoverageSection(ctx, cov, onChanged) {
  if (!cov || typeof cov !== 'object') return null;
  if (cov.adminOnly) {
    const tot = fmt.int(cov.totalProjects || 0);
    const covN = fmt.int(cov.coveredCount || 0);
    return h('div', { class: 'stack-sm' },
      h('p', { class: 'muted' }, t('Multi-project coverage ({scope}): {covered} of {total} workspace projects covered by the Caps API.', {
        scope: capScopeLabel(cov.capScope), covered: covN, total: tot,
      })));
  }
  const admin = isAdmin();
  const covered = Array.isArray(cov.covered) ? cov.covered : [];
  const uncovered = Array.isArray(cov.uncovered) ? cov.uncovered : [];
  const unknown = Array.isArray(cov.unknown) ? cov.unknown : [];
  const hasVertexLogging = covered.some((c) => c && c.vertexLogging && typeof c.vertexLogging === 'object');
  const formatReason = (raw) => {
    const k = String(raw || '').trim();
    if (!k) return '';
    return COVERAGE_REASON_LABELS[k] ? t(COVERAGE_REASON_LABELS[k]) : k;
  };
  const vertexLoggingCell = (r) => {
    const vl = r.vertexLogging;
    if (!vl || typeof vl !== 'object') return h('span', { class: 'text-muted' }, DASH);
    const tip = vl.note || vl.error || null;
    if (vl.enabled === true) return badge(t('Enabled'), 'success', { size: 'sm', dot: true, title: tip });
    const apiOff = Boolean(vl.apiDisabled || vl.error === 'api_disabled');
    if (apiOff) {
      return badge(t('API disabled'), 'neutral', {
        size: 'sm',
        title: t('aiplatform.googleapis.com is disabled on this project (Gemini Platform unused).'),
      });
    }
    const statusPill = vl.enabled === false
      ? badge(t('Disabled'), 'warning', { size: 'sm', dot: true, title: tip })
      : badge(t('Permission needed'), 'warning', {
        size: 'sm',
        title: t('Caps API needs roles/aiplatform.admin on this project to read or enable Vertex inference logging.'),
      });
    if (!admin) return statusPill;
    const enableBtn = button({
      label: vl.enabled === false ? t('Enable') : t('Enable / Guide'),
      size: 'xs',
      variant: vl.enabled === false ? 'primary' : 'secondary',
      onClick: () => runEnableVertexLogging(ctx, enableBtn, [r.project], onChanged),
    });
    return h('div', { class: 'row wrap' }, statusPill, enableBtn);
  };
  const rows = [
    ...covered.map((c) => ({
      project: c.project,
      role: c.role || 'managed',
      status: 'covered',
      antigravity: c.antigravityAvailable === true ? t('Enabled ({locs})', { locs: (c.antigravityLocations || []).join(', ') || 'global' })
        : (c.antigravityAvailable === false ? t('Not enabled') : DASH),
      vertexLogging: c.vertexLogging || null,
      rawReason: c.reason || '',
      detail: formatReason(c.reason),
    })),
    ...uncovered.map((pid) => ({
      project: pid,
      role: 'uncovered',
      status: 'uncovered',
      antigravity: DASH,
      vertexLogging: null,
      rawReason: '',
      detail: cov.capsScanAllProjects === true
        ? t('Caps API service account lacks IAM access — usage in this project is excluded from caps.')
        : t('Not tracked by Caps API — usage in this project is excluded from caps.'),
    })),
    ...unknown.map((pid) => ({
      project: pid,
      role: 'unknown',
      status: 'unknown',
      antigravity: DASH,
      vertexLogging: null,
      rawReason: '',
      detail: t('Capabilities could not be verified.'),
    })),
  ];
  if (!rows.length) return null;
  const cols = [
    { key: 'project', label: t('Project'), render: (r) => h('span', { class: 'cell-mono' }, r.project) },
    {
      key: 'status', label: t('Caps API'),
      render: (r) => {
        if (r.status === 'covered') return badge(r.role === 'hub' ? t('Covered (hub)') : t('Covered'), 'success', { size: 'sm', dot: true });
        if (r.status === 'uncovered') {
          const pill = badge(t('Not covered'), 'warning', { size: 'sm', dot: true });
          if (!admin) return pill;
          return h('div', { class: 'row wrap' },
            pill,
            button({
              label: t('Connect / Exclude'),
              size: 'xs',
              variant: 'secondary',
              onClick: () => openCapsOnboardingModal(ctx, { projects: [r.project], onChanged }),
            }));
        }
        return badge(t('Unknown'), 'neutral', { size: 'sm' });
      },
      value: (r) => r.status,
    },
    { key: 'antigravity', label: 'Antigravity', render: (r) => h('span', { class: 'cell-sub' }, r.antigravity), value: (r) => r.antigravity },
  ];
  if (hasVertexLogging) {
    cols.push({
      key: 'vertexLogging',
      label: t('Vertex logging'),
      render: (r) => vertexLoggingCell(r),
      value: (r) => (r.vertexLogging && typeof r.vertexLogging.enabled === 'boolean' ? (r.vertexLogging.enabled ? 'enabled' : 'disabled') : ''),
    });
  }
  cols.push({ key: 'detail', label: t('Detail'), sortable: false, wrap: true, render: (r) => h('span', { class: 'cell-sub' }, r.detail || DASH) });

  const actionableVl = rows
    .filter((r) => r.status === 'covered' && r.vertexLogging && r.vertexLogging.enabled !== true
      && !r.vertexLogging.apiDisabled && r.vertexLogging.error !== 'api_disabled')
    .map((r) => r.project);
  const toolbarBtns = [];
  if (admin && actionableVl.length) {
    const bulkVlBtn = button({
      label: t('Enable Vertex logging ({n})', { n: fmt.int(actionableVl.length) }),
      icon: 'zap',
      size: 'xs',
      variant: 'secondary',
      onClick: () => runEnableVertexLogging(ctx, bulkVlBtn, actionableVl, onChanged),
    });
    toolbarBtns.push(bulkVlBtn);
  }
  if (admin && uncovered.length) {
    toolbarBtns.push(button({
      label: t('Connect / Exclude'),
      icon: 'sliders',
      size: 'xs',
      variant: 'primary',
      onClick: () => openCapsOnboardingModal(ctx, { projects: uncovered, onChanged }),
    }));
  }

  return h('div', { class: 'stack-sm' },
    uncovered.length ? banner({
      tone: 'warning',
      title: t('{n} workspace project(s) not managed by Caps API', { n: fmt.int(uncovered.length) }),
      text: cov.capsScanAllProjects === true
        ? t('Caps API lacks IAM read access on {projects}. Grant IAM permissions or exclude temporary test projects so {scope} covers every active project.', {
          projects: uncovered.join(', '), scope: capScopeLabel(cov.capScope),
        })
        : t('Connect {projects} to Caps API (IAM + SCAN_ALL_PROJECTS) or exclude test projects so {scope} enforces across every active project.', {
          projects: uncovered.join(', '), scope: capScopeLabel(cov.capScope),
        }),
    }) : null,
    dataTable({
      title: t('Multi-project cap coverage ({scope})', { scope: capScopeLabel(cov.capScope) }),
      toolbar: toolbarBtns.length ? h('div', { class: 'row wrap' }, ...toolbarBtns) : null,
      searchable: rows.length > 8,
      pageSize: 8,
      columns: cols,
      rows,
    }));
}

/** People the Caps API can deny at once (2,500 & ~300 KiB per resource + tag-scoped/downward overflow). */
function capacityLabel(c) {
  if (!c || !isNum(c.min_capacity)) return DASH;
  if (c.attachment_mode === 'organization' || c.attachment_mode === 'auto') {
    return t('{n} people organization-wide', { n: fmt.int(c.min_capacity) });
  }
  if (c.attachment_mode === 'folder') return t('{n} people per folder', { n: fmt.int(c.min_capacity) });
  if (c.attachment_mode === 'scope') return t('{n} people per scope', { n: fmt.int(c.min_capacity) });
  return t('{n} people per project', { n: fmt.int(c.min_capacity) });
}

function capacitySub(c) {
  if (!c) return null;
  const mode = c.attachment_mode;
  let base;
  if (c.min_capacity === 0) {
    base = t('No available deny capacity remains (occupied by existing deny policies, reserved headroom, or the ~300 KiB per-resource byte limit).');
  } else if (c.overflow_enabled) {
    if (mode === 'organization' || mode === 'auto') {
      base = t('2,500 on the organization; extra people overflow to folders or managed projects below.');
    } else if (mode === 'folder') {
      base = t('2,500 on the folder; extra people overflow to the organization above or managed projects below.');
    } else if (mode === 'scope') {
      base = t('2,500 per scope resource; extra people overflow to the organization above or managed projects below.');
    } else {
      base = t('2,500 per project in Google Cloud; the rest go to the folder or organization with a rule that applies only to that project.');
    }
  } else if (mode === 'organization' || mode === 'auto') {
    base = t('2,500 on the organization. Overflow is disabled or the organization tag key gcp-ai-caps is not configured.');
  } else if (mode === 'folder') {
    base = t('2,500 on the folder. Overflow is disabled or the organization tag key gcp-ai-caps is not configured.');
  } else if (mode === 'scope') {
    base = t('2,500 per scope resource. Overflow is disabled or the organization tag key gcp-ai-caps is not configured.');
  } else {
    base = t('2,500 per project. Overflow is disabled or the organization / tag key gcp-ai-caps is not configured.');
  }
  const extra = [];
  const sharded = c.sharded_attachments && typeof c.sharded_attachments === 'object' ? Object.keys(c.sharded_attachments).length : 0;
  const hosts = Array.isArray(c.overflow_hosts) ? c.overflow_hosts.length : 0;
  if (sharded > 0) extra.push(t('{n} sharded attachment(s)', { n: fmt.int(sharded) }));
  if (hosts > 0) extra.push(t('{n} active overflow host(s)', { n: fmt.int(hosts) }));
  return extra.length ? `${base} \u00b7 ${extra.join(' \u00b7 ')}` : base;
}

function renderEnforcementStatus(ctx, host, e, warnings, fallbackRealtime = null, onChanged = null) {
  const backend = e.backend || null;
  const perms = Array.isArray(e.permissions) ? e.permissions.filter(Boolean) : [];
  let where = DASH;
  let whereSub = null;
  if (backend === 'iam_deny') {
    where = attachmentLabel(e.attachment);
    whereSub = e.policyId ? t('Deny policy {id}', { id: e.policyId }) : null;
  }
  append(host, [
    warningsNotice(warnings),
    externalChangeBanner(e.externalDenyChanges),
    h('div', { class: 'stack' },
      h('div', { class: 'enf-grid' },
        enfItem(t('Enforcement method'), backendLabel(backend), backendSub(backend)),
        enfItem(t('Applied at'), where, whereSub),
        enfItem(t('Applied by'), t('Caps API enforcer job'), t('The Caps API applies suspensions with its own enforcer job and IAM deny policy; this control plane holds no IAM deny role.')),
        enfItem(t('Real-time detection'), badge(t('Caps API'), 'success', { dot: true, size: 'sm' }), realtimeSub()),
        backend === 'iam_deny' ? enfItem(t('Deny capacity'), capacityLabel(e.capacity), capacitySub(e.capacity)) : null),
      backend === 'iam_deny' && (perms.length || e.geApp || e.agentPlatform) ? h('div', { class: 'row wrap' },
        h('span', { class: 'muted' }, t('Denied permissions')),
        h('div', { class: 'chips' }, perms.map((p) => h('span', { class: 'chip cell-mono' }, p))),
        e.geApp ? badge(t('Gemini Enterprise app also denied'), 'warning', { size: 'sm' }) : null,
        e.agentPlatform ? badge(t('Gemini Platform model calls also denied'), 'warning', { size: 'sm' }) : null) : null,
      projectCoverageSection(ctx, e.projectCoverage, onChanged),
      denySection(e),
      spendCapSection(e.spendCaps)),
  ]);
}

/**
 * Suspensions that were in force had disappeared from the deny policy: something outside the Caps API changed it.
 * attachments is a number for readers who may not see project ids.
 */
export function externalChangeBanner(c) {
  if (!c || !c.lastSeenAt) return null;
  const names = Array.isArray(c.attachments) ? c.attachments : [];
  const el = banner({
    tone: 'danger',
    title: t('The deny policy was changed outside this Caps API'),
    text: h('div', { class: 'stack-sm' },
      h('span', null, t('Suspensions of {n} people or service accounts were missing at {p} attachment points, first {first}, last {last}. Enforcement runs apply them again, but until then access was open.', {
        n: fmt.int(c.people), p: fmt.int(Array.isArray(c.attachments) ? names.length : c.attachments), first: fmt.dateTime(c.firstSeenAt), last: fmt.dateTime(c.lastSeenAt),
      })),
      h('span', null, t('Usually a second Caps API manages the same project with the same deny policy ID. Exclude the project from one of them, or set a different DENY_POLICY_ID for each.')),
      names.length ? h('div', { class: 'chips' }, names.map((a) => h('span', { class: 'chip cell-mono' }, a))) : null,
      h('span', { class: 'muted' }, t('This notice disappears 24 hours after the last time it was seen.'))),
  });
  el.setAttribute('data-testid', 'external-deny-changes');
  return el;
}

/** Method, attachment points with their capacity, the enforcement job and project spend caps (GET .../enforcement). */
function enforcementStatusCard(ctx, s, hooks) {
  const host = h('div', null, skeleton('lines'));
  const refreshBtn = button({ icon: 'refresh', size: 'sm', title: t('Refresh') });
  const out = card({
    title: t('Enforcement method'),
    subtitle: t('How the Caps API applies suspensions, where, and the project caps'),
    actions: refreshBtn,
    body: host,
  });
  const nextSignal = createScopedReloadSignal(ctx.signal);
  const refresh = () => {
    const signal = nextSignal();
    return load(host, () => api.get('/api/v1/governance/antigravity/enforcement', null, { signal }), (res) => {
      const e = (res && res.data) || {};
      if (hooks) {
        hooks.enforcement = e;
        if (hooks.onEnforcement) hooks.onEnforcement(e);
      }
      renderEnforcementStatus(ctx, host, e, (res && res.meta && res.meta.warnings) || [], (s && s.enforcement && s.enforcement.realtime) || null, () => {
        refresh();
        ctx.rerender();
      });
    }, { skeletonKind: 'lines', signal });
  };
  refreshBtn.addEventListener('click', () => refresh());
  if (hooks) hooks.refresh = refresh;
  refresh();
  return out;
}

/** Run now with an enforcement job: the request starts an execution and the job applies the changes later. */
function jobStarted(ctx, r, hooks) {
  const exec = shortName(r.execution) || shortName(r.operation);
  toast({
    title: t('Enforcement job started'),
    text: exec
      ? t('Execution {name} applies the changes with the service account of the job. The status here updates in about a minute.', { name: exec })
      : t('The enforcement job applies the changes with its own service account. The status here updates in about a minute.'),
    tone: 'success',
    timeout: 9000,
  });
  const later = (ms, fn) => scheduleAbortable(ctx && ctx.signal, ms, fn);
  if (hooks && hooks.refresh) later(10000, () => hooks.refresh());
  later(60000, () => { if (!document.querySelector('dialog[open]')) ctx.rerender(); });
}

/* ------------------------------------------------------------------ review queue */

function queueCard(ctx, s) {
  const policy = s.policy || {};
  const tz = getTimezone();
  const rt = (s.enforcement && s.enforcement.realtime) || {};
  const manual = (policy.enforcementMode || 'manual') === 'manual';
  const ccy = ccyOf(policy);
  const allowEnd = allowEndOf(policy);
  const allowLabel = allowEnd ? t('Allow until {time}', { time: fmt.dateTimeDay(allowEnd, tz) }) : t('Allow');
  const rows = manual ? s.reviewQueue : (Array.isArray(s.users) ? s.users.filter((u) => u.plannedAction === 'block') : null);
  let content;
  if (rows === null || rows === undefined) {
    content = emptyState({ icon: 'alert-triangle', tone: 'warning', compact: true, title: t('Cannot be determined'), body: t('The review queue is computed only when both the IAM policy and the usage telemetry can be read.') });
  } else if (!rows.length) {
    content = emptyState({ icon: 'check-circle', compact: true, title: manual ? t('No users awaiting review') : t('No suspensions planned'), body: t('No enforceable user is over the cap in this period.') });
  } else {
    const columns = isCredit(policy) ? [
      { key: 'email', label: t('User'), render: (r) => identityCell(r, r.exception ? t('Individual cap') : null) },
      { key: 'estimatedCost', label: t('This week'), align: 'num', render: (r) => usd(r.estimatedCost), value: (r) => r.estimatedCost },
      { key: 'freeWeek', label: t('Free credit this week'), align: 'num', render: (r) => creditWeekCell(r.credit), value: (r) => (r.credit ? r.credit.freeUsedWeek : null) },
      { key: 'paidMonth', label: t('Paid this month'), align: 'num', render: (r) => paidMonthCell(r.credit), value: (r) => (r.credit ? r.credit.paidMonth : null) },
      { key: 'overCapReasons', label: t('Why'), sortable: false, render: (r) => reasonBadges(r.overCapReasons), csv: (r) => (r.overCapReasons || []).join('|') },
    ] : [
      { key: 'email', label: t('User'), render: (r) => identityCell(r, r.exception ? t('Individual cap') : null) },
      { key: 'tokens', label: t('Tokens'), align: 'num', render: (r) => capValue(r.tokens, r.caps && r.caps.tokenCap, fmt.compact), value: (r) => r.tokens },
      { key: 'requests', label: t('Requests'), align: 'num', render: (r) => capValue(r.requests, r.caps && r.caps.requestCap, fmt.int), value: (r) => r.requests },
      { key: 'estimatedCost', label: t('Estimated cost'), align: 'num', render: (r) => capValue(r.estimatedCost, r.caps && r.caps.costCap, (v) => money(v, ccy)), value: (r) => r.estimatedCost },
      { key: 'capUsage', label: t('Cap usage'), align: 'num', render: (r) => capUsageCell(r.capUsage), value: (r) => r.capUsage },
      { key: 'overCapReasons', label: t('Cap reached'), sortable: false, render: (r) => reasonBadges(r.overCapReasons), csv: (r) => (r.overCapReasons || []).join('|') },
    ];
    if (manual) {
      columns.push({
        key: 'actions', label: '', actions: true,
        render: (r) => h('div', { class: 'row nowrap' },
          button({ label: t('Suspend'), icon: 'lock', size: 'sm', variant: 'danger', onClick: () => { if (requireAdmin(t('Suspend'), 'resourcemanager.projects.setIamPolicy')) decide(ctx, [r], 'suspend', backendOf(s), policy); } }),
          button({ label: allowLabel, size: 'sm', onClick: () => { if (requireAdmin(allowLabel, 'resourcemanager.projects.setIamPolicy')) decide(ctx, [r], 'allow', backendOf(s), policy); } })),
      });
    }
    content = dataTable({
      columns, rows, pageSize: 8, searchable: rows.length > 8, initialSort: { key: 'capUsage', dir: 'desc' },
      exportName: manual ? 'antigravity-review-queue' : 'antigravity-planned-suspensions',
      onRowClick: (r) => r.uid && openUserDrawer(r.uid, { email: r.email, range: capDrawerRange(policy), onChanged: () => ctx.rerender() }),
    });
  }
  const bulk = manual && rows && rows.length > 1 ? h('div', { class: 'row' },
    button({ label: t('Suspend all ({n})', { n: rows.length }), icon: 'lock', size: 'sm', variant: 'danger', onClick: () => { if (requireAdmin(t('Suspend'), 'resourcemanager.projects.setIamPolicy')) decide(ctx, rows, 'suspend', backendOf(s), policy); } }),
    button({ label: allowEnd ? t('Allow all until {time}', { time: fmt.dateTimeDay(allowEnd, tz) }) : t('Allow all'), size: 'sm', onClick: () => { if (requireAdmin(allowLabel, 'resourcemanager.projects.setIamPolicy')) decide(ctx, rows, 'allow', backendOf(s), policy); } })) : null;
  let title = t('Review queue');
  if (!manual) title = rt.configured ? t('Pending auto-suspension') : t('Suspended at the next run');
  let subtitle;
  if (isCredit(policy)) {
    subtitle = t('Paid budget spent and nothing free right now. A suspension ends automatically at the weekly reset or on the 1st of the month.');
  } else if (manual) {
    subtitle = policy.nextReset
      ? t('Users over their cap in the cap period {range}. A suspension ends automatically at {time}.', { range: capPeriodText(policy), time: fmt.dateTimeDay(policy.nextReset, tz) })
      : t('Users over their cap in this period. A suspension ends automatically when the settlement period resets.');
  } else if (rt.configured) {
    subtitle = t('Automatic mode (real-time): enforcement runs as soon as a usage log exceeds the cap; IAM changes take a few minutes to take effect.');
  } else {
    subtitle = t('Automatic mode: these users are over their cap and will be suspended by the next enforcement run.');
  }
  return card({ title, subtitle, actions: bulk, flush: true, body: content });
}

async function decide(ctx, rows, decision, backend, policy = {}) {
  const tz = getTimezone();
  const ccy = ccyOf(policy);
  const emails = rows.map((r) => r.email);
  const many = rows.length > 1;
  const suspend = decision === 'suspend';
  const accessLabel = blockedAccessLabel(policy);
  const allowEnd = allowEndOf(policy);
  const until = allowEnd ? fmt.dateTimeDay(allowEnd, tz) : null;
  const reset = policy.nextReset ? fmt.dateTimeDay(policy.nextReset, tz) : null;
  let title;
  if (suspend) title = many ? t('Suspend {n} users', { n: rows.length }) : t('Suspend {email}', { email: emails[0] });
  else if (until) title = many ? t('Allow {n} users until {time}', { n: rows.length, time: until }) : t('Allow {email} until {time}', { email: emails[0], time: until });
  else title = many ? t('Allow {n} users for this period', { n: rows.length }) : t('Allow {email} for this period', { email: emails[0] });
  let message = until
    ? t('{access} stays on until {time} ({relative}), even above the cap, and a suspended user is restored now. The allow rule then ends by itself and the default cap applies again. To end it earlier, select Revoke next to the user.', { access: accessLabel, time: until, relative: fmt.relative(allowEnd) })
    : t('The user keeps {access} until the settlement period ends, even above the cap. A suspended user is restored now.', { access: accessLabel });
  if (suspend) {
    if (reset) {
      message = t('{access} is removed now (deny policy) and restored automatically at {time}.', { access: accessLabel, time: reset });
    } else {
      message = t('{access} is removed now (deny policy) and restored automatically when the settlement period resets.', { access: accessLabel });
    }
  }
  // QA WS1-11: warn explicitly when 'Allow' / 'Restore now' replaces an existing individual cap rule.
  const cappedRows = !suspend ? rows.filter((r) => r && r.exception && r.exception.type === 'limit') : [];
  const detailParts = [];
  if (cappedRows.length) {
    const capWarn = cappedRows.length === 1
      ? t('Existing individual cap ({cap}) will be replaced with "Allow until end of period". After the period ends, the default cap applies unless you re-add the individual cap.', { cap: ruleDetail(cappedRows[0].exception, ccy) })
      : t('Existing individual caps for {n} users will be replaced with "Allow until end of period": {list}', {
        n: cappedRows.length,
        list: cappedRows.map((r) => `${r.email} (${ruleDetail(r.exception, ccy)})`).join(', '),
      });
    detailParts.push(banner({ tone: 'warning', title: t('Individual cap will be replaced'), text: capWarn }));
  }
  if (many) detailParts.push(h('p', { class: 'cell-sub' }, emails.join(', ')));
  const ok = await confirmDialog({
    title,
    message,
    details: detailParts.length ? h('div', { class: 'stack-sm' }, detailParts) : null,
    confirmLabel: suspend ? t('Suspend') : t('Allow'),
    tone: suspend ? 'danger' : 'primary',
  });
  if (!ok) return;
  try {
    const res = await postAction('/api/v1/governance/antigravity/review', { decision, uids: rows.map((r) => r.uid) });
    const results = (res.data && res.data.results) || [];
    const isUnk = (r) => Boolean(r && (r.status === 'unknown' || r.resultUnknown === true));
    const done = results.filter((r) => r && r.status === 'applied').length;
    // queued: recorded; the enforcement job (or the next run) applies it.
    const queued = results.filter((r) => r && r.status === 'queued');
    const unknown = results.filter(isUnk);
    const other = [...unknown, ...results.filter((r) => r && r.status !== 'applied' && r.status !== 'queued' && !isUnk(r))];
    let heading;
    if (unknown.length && !done && !queued.length) heading = t('{n} decisions have an unknown result; reload and check before retrying', { n: fmt.int(unknown.length) });
    else if (unknown.length) heading = t('{n} applied, {u} unknown result', { n: fmt.int(done), u: fmt.int(unknown.length) });
    else if (queued.length && !done) heading = t('{n} decisions recorded; the enforcement job applies them', { n: queued.length });
    else if (suspend) heading = reset ? t('{n} users suspended until {time}', { n: done, time: reset }) : t('{n} users suspended until the period resets', { n: done });
    else heading = until ? t('{n} users allowed until {time}', { n: done, time: until }) : t('{n} users allowed for this period', { n: done });
    const notes = queued.length ? [serverText(queued[0].message)] : [];
    toast({
      title: heading,
      text: notes.concat(other.map((r) => `${r.email || r.uid}: ${serverText(r.message)}`)).join(' ') || null,
      tone: other.length ? 'warning' : 'success', timeout: unknown.length ? 12000 : (other.length || queued.length ? 9000 : 4800),
    });
    if (queued.length) {
      [30000, 90000, 150000].forEach((ms) => {
        scheduleAbortable(ctx && ctx.signal, ms, () => {
          if (window.location.hash.startsWith('#/antigravity') && !document.querySelector('dialog[open]')) rerenderFresh(ctx);
        });
      });
    }
    rerenderFresh(ctx);
  } catch (err) {
    toast(writeErrorToast(err, t('Action refused')));
  }
}

/* ------------------------------------------------------------------ suspended users */

function suspendedCard(ctx, s) {
  const policy = s.policy || {};
  const tz = getTimezone();
  const ccy = ccyOf(policy);
  const rows = Array.isArray(s.users) ? [...s.users, ...(s.serviceAccounts || [])].filter((u) => u.state === SUSPENDED) : null;
  let content;
  if (rows === null) {
    content = emptyState({ icon: 'alert-triangle', tone: 'warning', compact: true, title: t('Cannot be determined'), body: t('Usage and IAM data could not be read, so the user population is unknown.') });
  } else if (!rows.length) {
    content = emptyState({ icon: 'user-check', compact: true, title: t('No suspended users'), body: t('Users suspended for exceeding a cap appear here with the time their access returns.') });
  } else {
    const columns = [
      { key: 'email', label: t('User'), render: (u) => identityCell(u) },
      { key: 'since', label: t('Suspended since'), render: (u) => (u.suspension && u.suspension.since ? fmt.dateTime(u.suspension.since) : h('span', { class: 'text-muted', title: t('Suspended before suspension records were kept') }, DASH)), value: (u) => (u.suspension ? u.suspension.since : null) },
      {
        key: 'restoreAt', label: t('Access returns'),
        render: (u) => {
          if (u.plannedAction === 'restore') return badge(t('At the next run'), 'success', { size: 'sm' });
          if (u.restoreAt) return h('div', { class: 'cell-stack' }, h('span', { class: 'fw-600' }, fmt.dateTimeDay(u.restoreAt, tz)), h('span', { class: 'cell-sub' }, fmt.relative(u.restoreAt)));
          return h('span', { class: 'cell-sub' }, t('When usage falls below the cap'));
        },
        value: (u) => u.restoreAt,
      },
      { key: 'reasons', label: t('Cap reached'), sortable: false, render: (u) => reasonBadges((u.suspension && u.suspension.reasons && u.suspension.reasons.length) ? u.suspension.reasons : u.overCapReasons) },
      { key: 'trigger', label: t('Suspended by'), render: (u) => (u.suspension ? h('div', { class: 'cell-stack' }, h('span', null, t(TRIGGER_LABELS[u.suspension.trigger] || u.suspension.trigger || DASH)), u.suspension.by ? h('span', { class: 'cell-sub truncate' }, u.suspension.by) : null) : h('span', { class: 'text-muted' }, DASH)), value: (u) => (u.suspension ? u.suspension.trigger : '') },
      { key: 'usage', label: t('Usage now'), align: 'num', render: (u) => h('div', { class: 'cell-stack' }, h('span', { class: 'fw-600' }, isNum(u.tokens) ? fmt.compact(u.tokens) : DASH), isNum(u.estimatedCost) ? h('span', { class: 'cell-sub' }, money(u.estimatedCost, ccy)) : null), value: (u) => u.tokens },
      { key: 'actions', label: '', actions: true, render: (u) => button({ label: t('Restore now'), icon: 'unlock', size: 'sm', onClick: () => { if (requireAdmin(t('Restore now'), 'resourcemanager.projects.setIamPolicy')) decide(ctx, [u], 'allow', backendOf(s), policy); } }) },
    ];
    content = dataTable({ columns, rows, pageSize: 8, searchable: rows.length > 8, exportName: 'antigravity-suspended', initialSort: { key: 'restoreAt', dir: 'asc' }, onRowClick: (u) => u.uid && openUserDrawer(u.uid, { email: u.email, range: capDrawerRange(policy), onChanged: () => ctx.rerender() }) });
  }
  return card({ title: t('Suspended users'), subtitle: resetText(policy), flush: true, body: content });
}

/* ------------------------------------------------------------------ exception rules */

function exceptionsCard(ctx, s) {
  const policy = s.policy || {};
  const tz = getTimezone();
  const ccy = ccyOf(policy);
  const rows = s.exceptions || [];
  const add = button({ label: t('Add rule'), icon: 'plus', size: 'sm', onClick: () => { if (requireAdmin(t('Add rule'), 'resourcemanager.projects.setIamPolicy')) editException(ctx, s, null); } });
  let content;
  if (!rows.length) {
    content = emptyState({ icon: 'shield', compact: true, title: t('No exception rules'), body: t('Add a rule to always allow a user, always block a user, or give a user an individual cap. Rules apply in both enforcement modes.') });
  } else {
    const added = (r) => [r.createdAt ? t('Added {time}', { time: fmt.dateTime(r.createdAt) }) : null, r.createdBy].filter(Boolean).join(' \u00b7 ');
    const columns = [
      { key: 'email', label: t('User'), render: (r) => identityCell(r, null, { compact: true }) },
      {
        key: 'type', label: t('Rule'),
        render: (r) => (r.type === 'limit'
          ? h('div', { class: 'cell-stack' }, ruleTypeBadge(r), h('span', { class: 'cell-sub' }, ruleDetail(r, ccy)))
          : ruleTypeBadge(r)),
        value: (r) => r.type || '',
        csv: (r) => (r.type === 'limit' ? `${capRuleText(r)} (${ruleDetail(r, ccy)})` : capRuleText(r)),
      },
      {
        key: 'until', label: t('Expires'),
        render: (r) => (r.until
          ? h('div', { class: 'cell-stack' }, h('span', { class: 'fw-600' }, fmt.dateTimeDay(r.until, tz)), h('span', { class: 'cell-sub' }, fmt.relative(r.until)))
          : h('span', { class: 'cell-sub' }, r.type === 'block' ? t('Until removed') : t('No expiry'))),
        // Soonest end first; rules without an end last.
        value: (r) => r.until || '9999',
        csv: (r) => r.until || '',
      },
      {
        key: 'note', label: t('Note'), sortable: false, wrap: true,
        render: (r) => h('div', { class: 'cell-stack' },
          h('span', null, r.note ? serverText(r.note) : DASH),
          added(r) ? h('span', { class: 'cell-sub' }, added(r)) : null),
        csv: (r) => [r.note || '', added(r)].filter(Boolean).join(' \u00b7 '),
      },
      {
        key: 'state', label: t('Access state'),
        render: (r) => (r.enforcementError && r.enforcementError.code === 'principal_not_found'
          ? h('div', { class: 'cell-stack' },
            badge(t('Not enforced: account not found'), 'danger', { size: 'sm', dot: true, title: t('IAM could not resolve this account, so the Enforcer wrote no deny entry. Check the spelling or remove the rule.') }),
            r.enforcementError.at ? h('span', { class: 'cell-sub' }, t('Reported {time}', { time: fmt.dateTime(r.enforcementError.at) })) : null)
          : statusBadge(r.state, { size: 'sm' })),
        value: (r) => (r.enforcementError ? 'principal_not_found' : r.state || ''),
      },
      {
        key: 'actions', label: '', actions: true,
        render: (r) => h('div', { class: 'row nowrap' },
          isAccount(r) && r.type !== 'limit' ? null : button({
            icon: 'edit',
            size: 'sm',
            title: t('Edit rule'),
            onClick: () => {
              if (!requireAdmin(t('Edit rule'), 'resourcemanager.projects.setIamPolicy')) return;
              if (isAccount(r)) editAccountCap({ email: r.email, exception: r }, accountOptions(ctx, s, r));
              else editException(ctx, s, r);
            },
          }),
          button({ label: t('Revoke'), size: 'sm', onClick: () => removeException(ctx, s, r) })),
      },
    ];
    content = dataTable({
      columns, rows, pageSize: 8, searchable: rows.length > 8, exportName: 'antigravity-exception-rules', initialSort: { key: 'until', dir: 'asc' },
      onRowClick: (r) => r.uid && openUserDrawer(r.uid, { email: r.email, range: capDrawerRange(policy), onChanged: () => ctx.rerender() }),
    });
  }
  return card({
    title: t('Exception rules'),
    subtitle: t('Per-user rules that take precedence over the default cap policy. A rule with an expiry ends by itself at that time; Revoke ends it now.'),
    actions: add, flush: true, body: content,
  });
}

function numberOrNull(input, integer) {
  const raw = input.value.trim();
  if (raw === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || (integer && !Number.isInteger(n))) return NaN;
  return n;
}

/** In automatic mode, saving an allow or limit rule starts an enforcement run right away; null in manual mode. */
function autoRunNote(policy) {
  if ((policy || {}).enforcementMode !== 'auto') return null;
  return h('p', { class: 'muted' }, t('Automatic mode: saving starts an enforcement run right away.'));
}

async function editException(ctx, s, existing) {
  const policy = s.policy || {};
  const ccy = ccyOf(policy);
  const state = {
    type: existing ? existing.type : 'allow',
    scope: existing && existing.scope === 'period' ? 'period' : 'permanent',
    capScope: (existing && existing.capScope) || '',
  };
  const listId = `agy-users-${Date.now()}`;
  const emailIn = textInput({ value: existing ? existing.email : '', placeholder: 'name@example.com', attrs: { list: listId, autocomplete: 'off', disabled: existing ? true : null, 'aria-label': t('User email') } });
  const datalist = h('datalist', { id: listId }, (s.users || []).map((u) => h('option', { value: u.email })));
  const tokenIn = textInput({ value: existing && isNum(existing.tokenCap) ? String(existing.tokenCap) : '', type: 'number', placeholder: t('Default'), attrs: { min: 0, step: 1000 } });
  const reqIn = textInput({ value: existing && isNum(existing.requestCap) ? String(existing.requestCap) : '', type: 'number', placeholder: t('Default'), attrs: { min: 0, step: 10 } });
  const credit = isCredit(policy);
  const ownCost = existing && isNum(existing.costCap) ? existing.costCap : null;
  const costPick = amountPicker({ value: ownCost || 0, currency: ccy, pricing: policy.pricing, allowDefault: true, isDefault: ownCost === null, defaultLabel: defaultCostLabel(policy, ccy) });
  const budgetIn = textInput({ value: existing && isNum(existing.paidBudget) ? String(existing.paidBudget) : '', type: 'number', placeholder: t('Default ({v})', { v: budgetText(policy.paidBudgetMonth) }), attrs: { min: 0, step: 10 } });
  const creditIn = textInput({ value: existing && isNum(existing.creditMonth) ? String(existing.creditMonth) : '', type: 'number', placeholder: t('Default ({v})', { v: usd(policy.creditPerUserMonth) }), attrs: { min: 0, step: 1 } });
  const noteIn = textInput({ value: existing ? existing.note || '' : '', placeholder: t('Reason (optional)'), attrs: { maxlength: 200 } });
  const capScopeSel = selectInput([
    { value: '', label: t('Follow global policy ({scope})', { scope: capScopeLabel(policy.capScope) }) },
    { value: 'total', label: t('Total across all managed projects') },
    { value: 'per_project', label: t('Per project separately') },
  ], state.capScope, (v) => { state.capScope = v; }, { 'aria-label': t('Multi-project scope') });
  const projCapsEd = projectCapsEditor(existing && existing.projectCaps, ccy);
  const blockProjectsIn = textInput({
    value: existing && Array.isArray(existing.projects) ? existing.projects.join(', ') : '',
    mono: true,
    placeholder: t('Empty = all managed projects (e.g., proj-a, proj-b)'),
    attrs: { autocomplete: 'off', spellcheck: 'false', 'aria-label': t('Blocked projects') },
  });
  const hasMultiProjInit = Boolean(
    (existing && existing.capScope)
    || (existing && existing.projectCaps && Object.keys(existing.projectCaps).length)
    || (existing && Array.isArray(existing.projects) && existing.projects.length),
  );
  const limitMultiProjBody = h('div', { class: 'stack' },
    field({ label: t('Multi-project scope'), control: capScopeSel }),
    projCapsEd.el);
  const blockMultiProjBody = field({
    label: t('Target projects (optional)'),
    help: t('Limit the block to specific GCP project IDs separated by commas. Leave empty to block all managed projects.'),
    control: blockProjectsIn,
  });
  const multiProjDetails = h('details', { class: 'period-advanced', open: hasMultiProjInit ? true : null },
    h('summary', { class: 'period-advanced-summary' }, t('Multi-project options (optional)')),
    h('div', { class: 'period-advanced-body stack' }, limitMultiProjBody, blockMultiProjBody));

  const capsRow = h('div', { class: 'stack' },
    credit
      ? h('div', { class: 'field-row' },
        field({ label: t('Paid budget per month (USD)'), help: t('Empty keeps the default. 0 = credits only.'), control: budgetIn }),
        field({ label: t('Credit per month (USD)'), help: t('Empty keeps the default, for example 15 for a Plus license.'), control: creditIn }))
      : field({ label: t('Cost cap ({ccy})', { ccy }), help: t('Use default keeps the cost cap of the cap policy.'), control: costPick }),
    h('div', { class: 'field-row' },
      field({ label: credit ? t('Token cap per week') : t('Token cap'), control: tokenIn }),
      field({ label: credit ? t('Request cap per week') : t('Request cap'), control: reqIn })));
  const periodEnd = allowEndOf(policy);
  const scopeField = field({
    label: t('Duration'),
    control: selectInput([
      { value: 'permanent', label: t('No expiry') },
      { value: 'period', label: periodEnd ? t('Until the cap period ends ({time})', { time: fmt.dateTimeDay(periodEnd) }) : t('This settlement period only') },
    ], state.scope, (v) => { state.scope = v; }),
  });
  const hint = h('p', { class: 'muted' });
  const runNote = autoRunNote(policy);
  const err = h('div', { class: 'field-error' });
  const sync = () => {
    capsRow.hidden = state.type !== 'limit';
    scopeField.hidden = state.type === 'block';
    limitMultiProjBody.hidden = state.type !== 'limit';
    blockMultiProjBody.hidden = state.type !== 'block';
    multiProjDetails.hidden = state.type === 'allow';
    hint.textContent = t(RULE_HINTS[state.type]);
    if (runNote) runNote.hidden = state.type === 'block';
  };
  const typeSel = selectInput([
    { value: 'allow', label: t('Always allow (never suspended)') },
    { value: 'limit', label: t('Individual cap') },
    { value: 'block', label: t('Always block') },
  ], state.type, (v) => { state.type = v; sync(); });
  const save = button({ label: t('Save rule'), variant: 'primary' });
  const m = openModal({
    title: existing ? t('Edit exception rule') : t('Add exception rule'),
    subtitle: t('Rules take precedence over the default cap policy in both enforcement modes.'),
    body: (el) => append(el, [
      field({ label: t('User email'), control: h('div', null, emailIn, datalist) }),
      h('div', { class: 'field-row' }, field({ label: t('Rule'), control: typeSel }), scopeField),
      capsRow,
      multiProjDetails,
      field({ label: t('Note'), control: noteIn }),
      hint, runNote, err]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), save]),
  });
  sync();
  save.addEventListener('click', async () => {
    err.textContent = '';
    const email = emailIn.value.trim().toLowerCase();
    if (!EMAIL_RE.test(email)) { err.textContent = t('Enter a valid email address.'); return; }
    const payload = { email, type: state.type, scope: state.type === 'block' ? 'permanent' : state.scope, note: noteIn.value.trim() };
    if (state.type === 'limit') {
      const caps = credit
        ? { tokenCap: numberOrNull(tokenIn, true), requestCap: numberOrNull(reqIn, true), paidBudget: numberOrNull(budgetIn, false), creditMonth: numberOrNull(creditIn, false) }
        : { tokenCap: numberOrNull(tokenIn, true), requestCap: numberOrNull(reqIn, true), costCap: costPick.valid() ? costPick.read() : NaN };
      if (Object.values(caps).some((v) => Number.isNaN(v))) { err.textContent = t('Caps must be numbers of zero or more (token and request caps are whole numbers).'); return; }
      const pCapsRes = projCapsEd.read();
      if (pCapsRes.error) { err.textContent = pCapsRes.error; return; }
      if (Object.values(caps).every((v) => v === null) && !pCapsRes.value) { err.textContent = t('Set at least one individual cap.'); return; }
      Object.assign(payload, caps);
      // Sent even when empty: the server keeps fields a request does not mention (merge), so clearing needs null.
      payload.capScope = state.capScope || null;
      payload.projectCaps = pCapsRes.value || null;
    }
    if (state.type === 'block') {
      payload.projects = parseProjectList(blockProjectsIn.value);
      const ok = await confirmDialog({ title: t('Always block {email}', { email }), message: t(RULE_HINTS.block), confirmLabel: t('Block'), tone: 'danger' });
      if (!ok) return;
    }
    setBusy(save, true, t('Saving'));
    try {
      let res;
      try {
        res = await postConfirmed('/api/v1/governance/antigravity/exceptions', payload);
      } catch (e1) {
        // QA WS4-06: the workspace has never seen this account (no usage, license, IAM access or org membership).
        // IAM cannot deny an account that does not exist, so ask before saving the rule anyway.
        if (!(e1 && e1.code === 'unknown_principal')) throw e1;
        const sure = await confirmDialog({
          title: t('Account not found'),
          message: errorText(e1),
          confirmLabel: t('Save anyway'),
          tone: 'danger',
        });
        if (!sure) { setBusy(save, false); return; }
        res = await postConfirmed('/api/v1/governance/antigravity/exceptions', { ...payload, confirmUnknown: true });
      }
      if (!res) { setBusy(save, false); return; }
      const ch = res.data.change;
      const run = res.data.run;
      const runNote = reconciliationNote(res.data && res.data.reconciliation, run);
      const enfErr = res.data && res.data.enforcementError;
      const text = enfErr && enfErr.code === 'principal_not_found'
        ? t('IAM could not resolve this account, so the Enforcer wrote no deny entry. Check the spelling or remove the rule.')
        : (ch
          ? `${email}: ${t(IAM_STATE_LABELS[ch.previousState] || ch.previousState)} \u2192 ${t(IAM_STATE_LABELS[ch.newState] || ch.newState)}`
          : runNote);
      toast({
        title: t('Exception rule saved'),
        text,
        tone: (run && run.error) || enfErr ? 'warning' : 'success',
        timeout: text ? 9000 : 4800,
      });
      scheduleJobRefresh(ctx, run);
      m.close();
      rerenderFresh(ctx);
    } catch (e) {
      setBusy(save, false);
      showInlineWriteError(err, e);
    }
  });
}

/** Removes one exception rule after a confirmation that says what happens next (see removeExceptionRule). */
async function removeException(ctx, s, r) {
  const user = (s.users || []).find((u) => u.email === r.email) || null;
  const removed = await removeExceptionRule({ email: r.email, rule: r, user, period: s.policy || {} });
  if (removed) rerenderFresh(ctx);
}

/* ------------------------------------------------------------------ prerequisites and policy */

function formatLocationList(entries) {
  const byProject = new Map();
  (entries || []).forEach((e) => {
    if (!e || !e.project || !e.location) return;
    if (!byProject.has(e.project)) byProject.set(e.project, []);
    byProject.get(e.project).push(e.location);
  });
  return Array.from(byProject.entries()).map(([proj, locs]) => `${proj} (${locs.join(', ')})`).join(', ');
}

function prerequisites(ctx, p) {
  const items = [];
  Object.entries(p.permissions || {}).forEach(([perm, ok]) => items.push([ok, perm, ok ? t('Granted') : t('Not granted to the control plane identity')]));
  const ml = p.metadataLogging || {};
  if (ml.checked) {
    const missing = ml.missingLocations || [];
    const enabled = ml.enabledLocations || [];
    if (missing.length) {
      const parts = [t('Off in {missing}', { missing: formatLocationList(missing) })];
      if (enabled.length) parts.push(t('On in {enabled}', { enabled: formatLocationList(enabled) }));
      items.push([false, t('Metadata logging (by location)'), parts.join(' \u00b7 '),
        t('Metadata logging is configured per location (global, us, eu) in Gemini Enterprise > Settings > AI developer tools > Compliance.')]);
    } else if (enabled.length) {
      items.push([true, t('Metadata logging (by location)'), t('On in {enabled}', { enabled: formatLocationList(enabled) })]);
    } else {
      items.push([false, t('Metadata logging (by location)'), t('AI developer tools not enabled in any scanned project')]);
    }
  }
  const telSub = p.telemetryDetected
    ? (p.lastActivityAt ? t('Detected \u00b7 last active {when}', { when: fmt.relative(p.lastActivityAt) }) : t('Detected'))
    : t('Not detected');
  items.push([p.telemetryDetected, t('Antigravity inference telemetry'), telSub,
    p.telemetryDetected ? null : t('Counted only when Antigravity for organizations writes businessaicode.googleapis.com/inference_response logs in a scanned project. Antigravity used with a personal account writes no such log.')]);
  return h('div', { class: 'stack' },
    h('div', { class: 'checklist' }, items.map(([ok, label, sub, hint]) => h('div', { class: 'check-item' },
      h('span', { class: ['ci-icon', ok ? 'ok' : 'no'] }, icon(ok ? 'check-circle' : 'x-circle', { size: 15 })),
      h('div', { class: 'ci-text' }, h('div', { class: 'cell-mono' }, label), h('div', { class: 'ci-sub' }, sub),
        hint ? h('div', { class: 'ci-sub' }, hint) : null)))));
}

/** Values the browser knows for an Intl key ('currency', 'timeZone'); [] in browsers without Intl.supportedValuesOf. */
function intlValues(key) {
  try {
    return typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf(key) : [];
  } catch (e) {
    return [];
  }
}

/** USD -> ccy from the daily official exchange-rate sync (or the rate of the price table in use), else null. */
function usdRate(ccy, pricing) {
  if (!ccy) return null;
  if (ccy === 'USD') return 1;
  if (pricing && pricing.fx && pricing.fx.to === ccy && isNum(pricing.fx.rate)) return pricing.fx.rate;
  const rates = (store.boot && store.boot.pricingAlerts && store.boot.pricingAlerts.fx && store.boot.pricingAlerts.fx.rates) || {};
  return rates[ccy] && isNum(rates[ccy].rate) ? rates[ccy].rate : null;
}

/** Every ISO 4217 code: the saved one and the currencies with a synced exchange rate first, then all others. */
function currencyCodes(saved) {
  const rates = (store.boot && store.boot.pricingAlerts && store.boot.pricingAlerts.fx && store.boot.pricingAlerts.fx.rates) || {};
  return [...new Set([saved, ...Object.keys(rates), 'USD', ...intlValues('currency')].filter(Boolean))];
}

/**
 * One-click amounts: 1x, 2x and 3x the power of ten closest to USD 1,000 in the cap currency, using the synced
 * exchange rate (KRW at about 1,400 per USD gives 1,000,000 / 2,000,000 / 3,000,000). No rate, no presets.
 */
const PRESET_BASE_USD = 1000;

function costPresets(ccy, pricing) {
  const rate = usdRate(ccy, pricing);
  if (!isNum(rate) || rate <= 0) return [];
  const unit = 10 ** Math.round(Math.log10(PRESET_BASE_USD * rate));
  return [1, 2, 3].map((k) => k * unit);
}

/**
 * Amount input with one-click presets (for example 1,000,000 / 2,000,000 / 3,000,000 KRW).
 * read() returns null for "use default", 0 for no cost cap, else the amount.
 */
function amountPicker({ value, currency, pricing = null, allowDefault = false, isDefault = false, defaultLabel = '' }) {
  const state = { value: isNum(value) ? value : 0, useDefault: isDefault };
  const input = textInput({ value: state.value ? String(state.value) : '', type: 'number', placeholder: t('Amount'), attrs: { min: 0, step: 'any', 'aria-label': t('Amount') } });
  const chips = h('div', { class: 'chips' });
  const preview = h('span', { class: 'amount-preview' });
  const render = () => {
    const opts = [];
    if (allowDefault) opts.push({ key: 'default', label: t('Use default'), pressed: state.useDefault });
    opts.push({ key: 'off', label: t('No cost cap'), pressed: !state.useDefault && !state.value });
    costPresets(currency, pricing).forEach((amount) => opts.push({ key: amount, label: fmt.currency(amount, currency, { compact: true }), pressed: !state.useDefault && state.value === amount }));
    mount(chips, opts.map((o) => h('button', {
      type: 'button', class: 'chip', 'aria-pressed': o.pressed ? 'true' : 'false',
      onclick: () => {
        if (o.key === 'default') { state.useDefault = true; input.value = ''; }
        else if (o.key === 'off') { state.useDefault = false; state.value = 0; input.value = ''; }
        else { state.useDefault = false; state.value = o.key; input.value = String(o.key); }
        render();
      },
    }, o.label)));
    if (state.useDefault) preview.textContent = defaultLabel || t('Default');
    else if (Number.isFinite(state.value) && state.value > 0) preview.textContent = fmt.currency(state.value, currency);
    else if (Number.isFinite(state.value) && state.value === 0) preview.textContent = t('No cost cap');
    else preview.textContent = '';
  };
  input.addEventListener('input', () => {
    state.useDefault = false;
    state.value = input.value.trim() === '' ? 0 : Number(input.value);
    render();
  });
  render();
  const el = h('div', { class: 'amount-picker' }, chips, h('div', { class: 'amount-row' }, input, preview));
  el.read = () => (state.useDefault ? null : state.value);
  el.valid = () => state.useDefault || (Number.isFinite(state.value) && state.value >= 0);
  return el;
}

function pricingSummary(pricing, ccy) {
  if (!pricing) return DASH;
  if (pricing.source === 'caps_api') {
    const c = pricing.counts || {};
    const parts = [t('Caps API price list')];
    if (pricing.configured && c.catalog) parts.push(t('{n} models', { n: fmt.int(c.catalog) }));
    else if (!pricing.configured) parts.push(t('no prices found'));
    if (pricing.fx && pricing.fx.rate) parts.push(t('1 USD = {rate} (Google rate, {date})', { rate: fmt.currency(pricing.fx.rate, ccy), date: pricing.fx.asOf ? fmt.date(String(pricing.fx.asOf).slice(0, 10), 'long') : DASH }));
    return parts.join(' \u00b7 ');
  }
  if (pricing.source === 'auto') {
    const c = pricing.counts || {};
    const parts = [t('Automatic')];
    if (pricing.configured) parts.push(t('billed prices for {b} models, Google price list for {c}', { b: fmt.int(c.billing || 0), c: fmt.int(c.catalog || 0) }));
    else parts.push(t('no prices found'));
    if (pricing.fx && pricing.fx.rate) parts.push(t('1 USD = {rate} (Google rate, {date})', { rate: fmt.currency(pricing.fx.rate, ccy), date: pricing.fx.asOf ? fmt.date(String(pricing.fx.asOf).slice(0, 10), 'long') : DASH }));
    return parts.join(' \u00b7 ');
  }
  if (!pricing.configured) return t('Entered prices: not set');
  // Per-model prices win; the single default price applies only to models without one (0 = not set).
  const models = (pricing.models || []).length;
  const fallback = (pricing.inputPerMillion || 0) > 0 || (pricing.outputPerMillion || 0) > 0;
  if (!models) return t('Entered prices: {inp} input \u00b7 {out} output per 1M tokens', { inp: money(pricing.inputPerMillion, ccy), out: money(pricing.outputPerMillion, ccy) });
  const parts = [t('Entered prices for {n} models', { n: fmt.int(models) })];
  if (fallback) parts.push(t('other models: {inp} input \u00b7 {out} output per 1M tokens', { inp: money(pricing.inputPerMillion, ccy), out: money(pricing.outputPerMillion, ccy) }));
  return parts.join(' \u00b7 ');
}

function usedPriceTable(pricing, ccy) {
  const rows = (pricing && pricing.used) || [];
  if (!rows.length) return null;
  const sourceBadge = (p) => {
    if (!p) return badge(t('No price'), 'warning', { size: 'sm' });
    const raw = String(p.source || '').trim();
    const mapped = PRICE_SOURCE_LABELS[raw];
    const tone = PRICE_SOURCE_TONES[raw] || 'neutral';
    return badge(mapped ? t(mapped) : t('Catalog price'), tone, { size: 'sm', title: !mapped && raw ? raw : null });
  };
  return dataTable({
    title: t('Prices of models used in this period (per 1M tokens)'), searchable: false, pageSize: 6,
    columns: [
      {
        key: 'model', label: t('Model'),
        render: (r) => h('div', { class: 'cell-stack' }, h('span', { class: 'cell-mono' }, r.model), h('div', null, sourceBadge(r.price))),
        csv: (r) => r.model,
      },
      {
        // Cached prompt tokens are billed at their own price (second line); without one they count at the input price.
        key: 'input', label: t('Input'), align: 'num',
        render: (r) => (r.price
          ? h('div', { class: 'cell-stack' }, h('span', null, money(r.price.input, ccy)),
            isNum(r.price.cached)
              ? h('span', { class: 'cell-sub' }, t('cached {v}', { v: money(r.price.cached, ccy) }))
              : h('span', { class: 'cell-sub', title: t('No cached-token price: cached tokens count at the input price') }, t('cached = input')))
          : DASH),
        value: (r) => (r.price ? r.price.input : null),
        csv: (r) => (r.price ? r.price.input : ''),
      },
      { key: 'output', label: t('Output'), align: 'num', render: (r) => (r.price ? money(r.price.output, ccy) : DASH), value: (r) => (r.price ? r.price.output : null) },
    ],
    rows,
  });
}

function capModelSelect(value, onChange) {
  return selectInput([
    { value: 'period', label: t('Fixed caps per period (default)') },
    { value: 'credit_budget', label: t('Weekly free credit + monthly paid budget') },
  ], value, onChange, { 'aria-label': t('Caps') });
}

function tzChoices(workspaceTz, current) {
  return [...new Set([workspaceTz, current, 'UTC', ...intlValues('timeZone')].filter(Boolean))].map((z) => ({ value: z, label: z === workspaceTz ? `${z} (${t('workspace')})` : z }));
}

function priceInfoBlock(pricing, ccy) {
  let desc;
  if (pricing.source === 'caps_api') {
    desc = t('Synced automatically from Caps API official SKU catalog & overrides.');
  } else if (pricing.source === 'manual') {
    desc = t('Uses entered token prices from Settings > Governance policy.');
  } else {
    desc = t('Auto-matched from billing account rates and public Google Cloud list prices.');
  }
  return h('div', { class: 'ag-price-strip' },
    h('span', { class: 'ag-price-strip-ico', 'aria-hidden': 'true' }, icon('dollar', { size: 13 })),
    h('div', { class: 'cell-stack' },
      h('span', { class: pricing.configured ? 'fw-600' : 'fw-600 text-warning' }, pricingSummary(pricing, ccy)),
      h('span', { class: 'cell-sub' }, desc)));
}

function quotaToggleField({ checked, supported, onChange }) {
  let current = Boolean(checked);
  const note = h('div', { class: 'quota-toggle-note' });
  const syncNote = () => {
    if (!supported) {
      note.textContent = t('Requires Caps API v1.5.0+ to toggle at runtime.');
      return;
    }
    note.textContent = current
      ? t('On: Regular Quota = $0 · only Overage counts toward cost caps.')
      : t('Off (default): Regular Quota & Overage both count toward cost caps.');
  };
  syncNote();
  const labelText = t('Exempt included seat quota (Regular Quota = $0; bill Overage only)');
  const sw = switchInput({
    checked: current,
    disabled: !supported,
    label: labelText,
    onChange: (v) => {
      current = Boolean(v);
      syncNote();
      if (onChange) onChange(current);
    },
  });
  const toggleRow = h('div', {
    class: 'quota-toggle-row',
    title: !supported ? t('Runtime Regular Quota switching requires Caps API v1.5.0+.') : null,
  },
    sw,
    h('span', { class: supported ? 'fw-600' : 'text-muted' }, labelText),
    !supported ? badge(t('Caps API v1.5+ required'), 'neutral', { size: 'sm', title: t('Runtime Regular Quota switching requires Caps API v1.5.0+.') }) : null);
  return field({
    label: t('Regular quota billing'),
    control: h('div', { class: 'stack-sm' }, toggleRow, note),
  });
}

function todayIsoInZone(tz) {
  try {
    const parts = new Intl.DateTimeFormat('en-CA', { timeZone: tz || 'UTC', year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(new Date());
    const get = (type) => (parts.find((p) => p.type === type) || {}).value || '';
    const iso = `${get('year')}-${get('month')}-${get('day')}`;
    return /^\d{4}-\d{2}-\d{2}$/.test(iso) ? iso : new Date().toISOString().slice(0, 10);
  } catch (e) {
    return new Date().toISOString().slice(0, 10);
  }
}

function monthDayOptions() {
  return Array.from({ length: 31 }, (_, i) => {
    const d = i + 1;
    if (d === 1) return { value: '1', label: t('Day 1 (1st to month end)') };
    if (d >= 29) return { value: String(d), label: t('Day {d} (last day in shorter months)', { d: fmt.int(d) }) };
    return { value: String(d), label: t('Day {d}', { d: fmt.int(d) }) };
  });
}

/** Credit caps: monthly credit (weekly free share for Gemini), a monthly paid budget per person and optionally one for
 * everyone, all in USD; the weekly reset follows the project's 7-day Antigravity credit cycle. */
async function editCreditPolicy(ctx, policy) {
  const workspaceTz = (store.boot && store.boot.workspace && store.boot.workspace.timezone) || 'UTC';
  const toggleSupported = policy.quotaToggleSupported !== false;
  const state = {
    model: 'credit_budget', tz: policy.resetTimezone || workspaceTz,
    weekday: isNum(policy.resetWeekday) ? policy.resetWeekday : 0, at: policy.resetTime || '00:00',
    budgetMode: !isNum(policy.paidBudgetMonth) ? 'none' : (policy.paidBudgetMonth === 0 ? 'credits' : 'limit'),
    excludeIncludedQuota: Boolean(policy.excludeIncludedQuota),
  };
  const numIn = (v, step, placeholder) => textInput({ value: isNum(v) ? String(v) : '', type: 'number', placeholder: placeholder || '', attrs: { min: 0, step } });
  const creditIn = numIn(isNum(policy.creditPerUserMonth) ? policy.creditPerUserMonth : 10, 1);
  const weeklyNote = h('span', { class: 'cell-sub' });
  const syncWeekly = () => {
    const v = Number(creditIn.value);
    weeklyNote.textContent = creditIn.value.trim() !== '' && Number.isFinite(v) && v >= 0 ? t('{w} free per person per week (Gemini models only)', { w: usd(v / 4) }) : '';
  };
  creditIn.addEventListener('input', syncWeekly);
  const preset = (label, v) => button({ label, size: 'sm', onClick: () => { creditIn.value = String(v); syncWeekly(); } });
  const budgetIn = numIn(state.budgetMode === 'limit' ? policy.paidBudgetMonth : 100, 10);
  budgetIn.hidden = state.budgetMode !== 'limit';
  const budgetSeg = segmented([
    { value: 'none', label: t('No limit') }, { value: 'credits', label: t('Credits only') }, { value: 'limit', label: t('Monthly limit') },
  ], state.budgetMode, (v) => { state.budgetMode = v; budgetIn.hidden = v !== 'limit'; });
  const orgIn = numIn(policy.orgPaidBudgetMonth, 10, t('No limit'));
  const weekdaySel = selectInput(WEEKDAYS.map((d, i) => ({ value: String(i), label: t(d) })), String(state.weekday), (v) => { state.weekday = Number(v); });
  const timeIn = textInput({ value: state.at, attrs: { placeholder: '00:00', maxlength: 5, inputmode: 'numeric' } });
  const tokenIn = textInput({ value: isNum(policy.tokenCap) ? String(policy.tokenCap) : '0', type: 'number', attrs: { min: 0, step: 1000 } });
  const reqIn = textInput({ value: isNum(policy.requestCap) ? String(policy.requestCap) : '0', type: 'number', attrs: { min: 0, step: 10 } });
  const groupFields = groupWarningFields(policy, policy.features || {});
  const how = h('ul', { class: 'muted stack-sm' },
    h('li', null, t('Each person can use the weekly free credit for Gemini models. Claude is always paid.')),
    h('li', null, t('Paid usage counts against the monthly paid budget. While budget is left, nobody is stopped.')),
    h('li', null, t('When the budget is spent, the person is stopped once nothing is free: the week\'s free credit is used up, or they pay again.')),
    h('li', null, t('They are restored automatically at the weekly reset (new free credit) and on the 1st of the month (new budget). Nobody is stopped permanently.')));
  const err = h('div', { class: 'field-error' });
  const save = button({ label: t('Save policy'), variant: 'primary' });
  syncWeekly();
  const m = openModal({
    title: t('Edit cap policy'),
    subtitle: t('Amounts are in USD, like the Antigravity credit. Give specific people a different budget from the Paid budget column or with exception rules.'),
    wide: true,
    body: (el) => append(el, [
      banner({
        tone: 'info',
        title: t('Legacy credit-budget cap model'),
        text: t('This workspace still uses the legacy weekly credit + monthly paid budget model. You can keep using it or switch to standard fixed caps per period below.'),
      }),
      field({
        label: t('Caps'),
        control: capModelSelect(state.model, (v) => {
          state.model = v;
          if (v === 'period') {
            m.close();
            // Credit caps report their weekly cycle as `period`; fixed caps start from the saved period (monthly by
            // default), never from the weekly credit reset.
            editPolicy(ctx, {
              ...policy, capModel: 'period', period: policy.periodSetting || 'monthly', window: policy.windowSetting || 'calendar',
            });
          }
        }),
      }),
      quotaToggleField({
        checked: state.excludeIncludedQuota,
        supported: toggleSupported,
        onChange: (v) => { state.excludeIncludedQuota = v; },
      }),
      h('div', { class: 'field-row' },
        field({ label: t('Credit per person per month (USD)'), help: t('Gemini Enterprise Standard 10, Plus 15. Google applies a quarter of it every 7 days.'), control: h('div', { class: 'stack-sm' }, creditIn, h('div', { class: 'row' }, preset(t('Standard {v}', { v: '$10' }), 10), preset(t('Plus {v}', { v: '$15' }), 15)), weeklyNote) }),
        field({ label: t('Paid budget per person per month (USD)'), help: t('Claude and Gemini beyond the free credit. Credits only = no paid usage.'), control: h('div', { class: 'stack-sm' }, budgetSeg, budgetIn) })),
      h('div', { class: 'field-row' },
        field({ label: t('Paid budget for everyone per month (USD)'), help: t('Optional. When everyone together has spent it, everyone is credits only until the 1st. Empty = no limit.'), control: orgIn }),
        field({ label: t('Reset time zone'), control: selectInput(tzChoices(workspaceTz, state.tz), state.tz, (v) => { state.tz = v; }) })),
      h('div', { class: 'field-row' },
        field({ label: t('Weekly reset day'), help: t('The project\'s 7-day Antigravity credit cycle starts at its first request; use the same day and time.'), control: weekdaySel }),
        field({ label: t('Reset time'), help: t('HH:MM in the reset time zone'), control: timeIn })),
      h('div', { class: 'field-row' },
        field({ label: t('Token cap per user per week'), help: t('Optional. 0 disables it.'), control: tokenIn }),
        field({ label: t('Request cap per user per week'), help: t('Optional. 0 disables it.'), control: reqIn })),
      groupFields ? groupFields.el : null,
      field({ label: t('How it works'), control: how }),
      field({ label: t('Token prices'), control: priceInfoBlock(policy.pricing || {}, 'USD') }),
      err]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), save]),
  });
  save.addEventListener('click', async () => {
    err.textContent = '';
    const amount = (input) => (input.value.trim() === '' ? NaN : Number(input.value));
    const creditVal = amount(creditIn);
    if (!Number.isFinite(creditVal) || creditVal < 0) { err.textContent = t('Enter the credit as a number of zero or more.'); return; }
    let budget = -1;
    if (state.budgetMode === 'credits') budget = 0;
    if (state.budgetMode === 'limit') {
      budget = amount(budgetIn);
      if (!Number.isFinite(budget) || budget < 0) { err.textContent = t('Enter the paid budget as a number of zero or more.'); return; }
    }
    let org = -1;
    if (orgIn.value.trim() !== '') {
      org = amount(orgIn);
      if (!Number.isFinite(org) || org < 0) { err.textContent = t('Enter the paid budget as a number of zero or more.'); return; }
    }
    const tc = Number(tokenIn.value);
    const rc = Number(reqIn.value);
    if (!Number.isInteger(tc) || tc < 0 || !Number.isInteger(rc) || rc < 0) { err.textContent = t('Caps must be whole numbers of zero or more.'); return; }
    const at = String(timeIn.value || '').trim();
    if (!/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(at)) { err.textContent = t('Enter the reset time as HH:MM, for example 09:00.'); return; }
    const values = {
      cap_model: state.model, credit_per_user_month: creditVal, paid_budget_month: budget, org_paid_budget_month: org,
      reset_timezone: state.tz, reset_weekday: state.weekday, reset_time: at, token_cap: tc, request_cap: rc,
    };
    if (toggleSupported) values.exclude_included_quota = state.excludeIncludedQuota;
    const extra = groupFields ? groupFields.read() : { values: {} };
    if (extra.error) { err.textContent = extra.error; return; }
    await savePolicy(ctx, m, save, err, { ...values, ...extra.values });
  });
}

/** Saves the policy editor: shows who the change would suspend first, and stays open when nothing was saved. */
async function savePolicy(ctx, m, save, err, values) {
  setBusy(save, true, t('Checking the impact'));
  try {
    const res = await saveGovernance(values);
    if (!res) { setBusy(save, false); return; }
    const run = res.data && res.data.enforcement;
    const note = enforcementRunNote(run);
    toast({
      title: t('Cap policy saved'),
      text: note,
      tone: run && run.error ? 'warning' : 'success',
      timeout: note ? 9000 : 4800,
    });
    scheduleJobRefresh(ctx, run);
    m.close();
    ctx.rerender();
  } catch (e) {
    setBusy(save, false);
    showInlineWriteError(err, e);
  }
}

/** Default fixed caps per configurable period (daily, weekly, monthly from any day 1-31, or custom N-day cycle). */
/* ------------------------------------------------------------------ policy editor: per-scope tabs */

/**
 * The policy editor edits every cap scope in one place: the default per-person policy (saved with the editor's
 * button), and per-person, per-group and per-project caps (each saved from its own row editor, the same editors the
 * Users, Groups and Project caps tabs use). The reset schedule set on the default tab applies to all of them.
 */
function scopeIntro(text) {
  return h('div', { class: 'cell-sub' }, text);
}

function scopeToolbar(...children) {
  return h('div', { class: 'row wrap' }, ...children);
}

function createScopedReloadSignal(parentSignal) {
  let current = null;
  if (parentSignal && typeof parentSignal.addEventListener === 'function') {
    parentSignal.addEventListener('abort', () => { if (current) current.abort(); }, { once: true });
  }
  return () => {
    if (current) current.abort();
    const ac = new AbortController();
    current = ac;
    if (parentSignal && parentSignal.aborted) ac.abort();
    return ac.signal;
  };
}

function policyUsersPanel(ctx, policy) {
  const ccy = ccyOf(policy);
  const list = h('div');
  let status = null;
  const nextSignal = createScopedReloadSignal(ctx.signal);
  const subCtx = { ...ctx, rerender: () => { rerenderFresh(ctx); reload(true); } };
  const emailIn = textInput({ type: 'email', placeholder: 'name@example.com', attrs: { 'aria-label': t('Email') } });
  const openFor = (email) => {
    const users = [...((status && status.users) || []), ...((status && status.serviceAccounts) || [])];
    const existing = users.find((u) => u.email === email);
    if (isAccountEmail(email)) {
      if (!((status && status.features) || {}).serviceAccountCaps) { toast({ title: t('Caps for service accounts need Caps API 1.9.0 or newer.'), tone: 'warning' }); return; }
      editAccountCap(existing || { email, exception: null }, accountOptions(subCtx, { policy: (status && status.policy) || policy }, existing || {}));
      return;
    }
    editPersonCap(subCtx, { ...(status || {}), policy: (status && status.policy) || policy },
      existing || { email, exception: null, estimatedCost: null });
  };
  const addBtn = button({
    label: t('Set a cap for a person or service account'), icon: 'plus', variant: 'primary',
    onClick: () => {
      const email = String(emailIn.value || '').trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) { toast({ title: t('Enter a valid email address.'), tone: 'warning' }); return; }
      openFor(email);
    },
  });
  function reload(fresh = false) {
    const sig = nextSignal();
    load(list, () => api.get('/api/v1/governance/antigravity/status', fresh ? { refresh: '1', fresh: '1' } : null, { signal: sig }), (res) => {
      status = res.data || {};
      const users = [...(status.users || []), ...(status.serviceAccounts || [])].filter((u) => u && u.email);
      const capText = (u) => {
        const r = u.exception;
        if (!r) return t('Default policy');
        if (r.type === 'limit') {
          const base = isNum(r.costCap) ? (r.costCap ? fmt.currency(r.costCap, ccy) : t('No limit')) : null;
          const pcCount = r.projectCaps && typeof r.projectCaps === 'object' ? Object.keys(r.projectCaps).length : 0;
          if (base && pcCount) return `${base} \u00b7 ${t('{n} project caps', { n: pcCount })}`;
          if (pcCount) return t('{n} project caps', { n: pcCount });
          if (base) return base;
        }
        return capRuleText(r);
      };
      mount(list, dataTable({
        columns: [
          { key: 'email', label: t('Person or service account'), render: (u) => identityCell(u) },
          { key: 'cap', label: t('Applied cap'), render: (u) => (u.exception ? badge(capText(u), 'info', { size: 'sm' }) : h('span', { class: 'muted' }, capText(u))), value: (u) => capText(u) },
          { key: 'estimatedCost', label: t('Cost this period'), align: 'num', render: (u) => (isNum(u.estimatedCost) ? money(u.estimatedCost, ccy) : DASH), value: (u) => u.estimatedCost },
          { key: 'edit', label: '', render: (u) => (u.protected ? null : button({ label: t('Edit'), size: 'sm', onClick: () => openFor(u.email) })) },
        ],
        rows: users, pageSize: 8, searchKeys: ['email'], initialSort: { key: 'estimatedCost', dir: 'desc' },
        emptyText: t('No usage this period yet. Add a person above to set an individual cap.'),
      }));
    }, { signal: sig });
  }
  reload();
  return h('div', { class: 'stack' },
    scopeIntro(t('Individual caps override the group and default caps for that person.')),
    scopeToolbar(emailIn, addBtn),
    list);
}

function policyGroupsPanel(ctx, policy) {
  const ccy = ccyOf(policy);
  const list = h('div');
  let data = null;
  let status = null;
  const nextSignal = createScopedReloadSignal(ctx.signal);
  const ctxForGroup = () => ({ ...(status || {}), policy: (data && data.policy) || policy });
  const open = (existing) => openGroupModal(ctx, ctxForGroup(), {
    existing, policy: (data && data.policy) || policy, iamGroups: (data && data.iamGroups) || [], onSaved: () => reload(),
  });
  const addBtn = button({ label: t('Add group cap'), icon: 'plus', variant: 'primary', onClick: () => open(null) });
  function reload() {
    const sig = nextSignal();
    load(list, async () => {
      const [g, st] = await Promise.all([
        api.get('/api/v1/governance/antigravity/groups', null, { signal: sig }),
        status ? Promise.resolve(null) : api.get('/api/v1/governance/antigravity/status', null, { signal: sig }).catch(() => null),
      ]);
      if (st) status = st.data || {};
      return g;
    }, (res) => {
      data = res.data || {};
      const groups = (Array.isArray(data.groups) ? data.groups : []).filter((g) => g && (g.id || g.name));
      mount(list, dataTable({
        columns: [
          { key: 'name', label: t('Group'), render: (g) => h('div', { class: 'cell-stack' }, h('span', { class: 'cell-main' }, g.name || g.id), h('span', { class: 'cell-sub' }, g.id || '')) },
          { key: 'cap', label: t('Group cap'), render: (g) => groupRuleCell(g, ccy), value: (g) => (g.capRule ? g.capRule.costCap : null) },
          { key: 'memberCount', label: t('Members'), align: 'num', render: (g) => fmt.int(isNum(g.memberCount) ? g.memberCount : (g.members || []).length), value: (g) => (isNum(g.memberCount) ? g.memberCount : (g.members || []).length) },
          { key: 'edit', label: '', render: (g) => button({ label: t('Edit'), size: 'sm', onClick: () => open(g) }) },
        ],
        rows: groups, pageSize: 8, searchKeys: ['name', 'id'],
        emptyText: t('No group caps yet. Add a group to give a team a shared cap or a cap per member.'),
      }));
    }, { signal: sig });
  }
  reload();
  return h('div', { class: 'stack' },
    scopeIntro(t('A group cap is either one shared cap for the whole team or the same cap for each member. It applies to members without an individual cap.')),
    scopeToolbar(addBtn),
    list);
}

function policyProjectsPanel(ctx, policy) {
  const ccy = ccyOf(policy);
  const list = h('div');
  const nextSignal = createScopedReloadSignal(ctx.signal);
  const addBtn = button({ label: t('Add project hard cap'), icon: 'plus', variant: 'primary', onClick: () => openProjectCapModal(ctx, null, ccy, () => reload(), capOptions) });
  let capOptions = {};
  function reload() {
    const sig = nextSignal();
    load(list, () => api.get('/api/v1/governance/antigravity/project-caps', null, { signal: sig }), (res) => {
      const d = res.data || {};
      const pccy = d.currency || ccy;
      const items = (Array.isArray(d.projects) ? d.projects : []).map((x) => normalizeProjectCapItem(x, pccy)).filter((x) => x.projectId);
      capOptions = { accountChoice: Boolean(d.accountChoice), accountsTracked: d.accountsTracked !== false, projects: items };
      mount(list, dataTable({
        columns: [
          { key: 'projectId', label: t('Project'), render: (p) => h('span', { class: 'cell-mono' }, p.projectId) },
          { key: 'amount', label: t('Hard cap'), align: 'num', render: (p) => (p.hasCap ? fmt.currency(p.amount, p.currency) : h('span', { class: 'muted' }, t('No cap'))), value: (p) => p.amount },
          { key: 'spent', label: t('Spent this month'), align: 'num', render: (p) => fmt.currency(p.spent, p.spentCurrency || p.currency), value: (p) => p.spent },
          { key: 'state', label: t('Status'), render: (p) => projectCapStatusPill(p), value: (p) => p.state },
          { key: 'edit', label: '', render: (p) => button({ label: p.hasCap ? t('Edit') : t('Set cap'), size: 'sm', onClick: () => openProjectCapModal(ctx, p, pccy, () => reload(), capOptions) }) },
        ],
        rows: items, pageSize: 8, searchKeys: ['projectId'],
        emptyText: t('No managed projects found.'),
      }));
    }, { signal: sig });
  }
  reload();
  return h('div', { class: 'stack' },
    scopeIntro(t('A project hard cap limits the total AI spend of one project for everyone in it.')),
    scopeToolbar(addBtn),
    list);
}

async function editPolicy(ctx, policy) {
  if (isCredit(policy)) { editCreditPolicy(ctx, policy); return; }
  const pricing = policy.pricing || {};
  const workspaceTz = (store.boot && store.boot.workspace && store.boot.workspace.timezone) || 'UTC';
  const saved = typeof policy.currencySetting === 'string' ? policy.currencySetting : ccyOf(policy);
  const initialTz = policy.resetTimezone || workspaceTz;
  const savedCycleStart = policy.cycleStart && policy.cycleStart !== '1970-01-01' ? policy.cycleStart : '';
  const toggleSupported = policy.quotaToggleSupported !== false;
  const state = {
    period: policy.period || 'monthly',
    window: policy.window || 'calendar',
    tz: initialTz,
    currency: saved,
    weekday: isNum(policy.resetWeekday) ? policy.resetWeekday : 0,
    day: isNum(policy.resetDay) && policy.resetDay >= 1 && policy.resetDay <= 31 ? policy.resetDay : 1,
    cycleDays: isNum(policy.cycleDays) && policy.cycleDays >= 1 && policy.cycleDays <= 92 ? policy.cycleDays : 30,
    cycleStart: savedCycleStart || todayIsoInZone(initialTz),
    at: policy.resetTime || '00:00',
    model: 'period',
    capScope: policy.capScope === 'per_project' ? 'per_project' : 'total',
    excludeIncludedQuota: Boolean(policy.excludeIncludedQuota),
    wtuEdition: ['plus', 'standard'].includes(policy.wtuEdition) ? policy.wtuEdition : 'auto',
    wtuAnchor: policy.wtuAnchorProject || '',
    services: policy.meteredServices || ['antigravity'],
    accounts: policy.serviceAccountCaps || 'explicit_only',
  };
  const features = policy.features || {};
  const uid = `agy-pol-${Date.now()}`;
  const shownCcy = () => state.currency || (saved ? 'USD' : ccyOf(policy));
  const num = (v, step, min = 0) => textInput({ value: isNum(v) ? String(v) : '0', type: 'number', attrs: { min, step } });
  const tokenIn = num(policy.tokenCap, 1000);
  const reqIn = num(policy.requestCap, 10);
  const costHost = h('div');
  let cost = null;
  const renderCost = (value) => {
    const prev = value !== undefined ? value : (cost ? cost.read() : (policy.costCap || 0));
    cost = amountPicker({ value: prev || 0, currency: shownCcy(), pricing });
    mount(costHost, cost);
  };
  const billingLabel = saved ? t('Billing account currency') : t('Billing account currency ({ccy})', { ccy: ccyOf(policy) });
  const currencyOptions = [{ value: '', label: billingLabel }, ...currencyCodes(saved).map((c) => ({ value: c, label: c }))];
  const currencySel = selectInput(currencyOptions, state.currency, (v) => { state.currency = v; renderCost(); }, { 'aria-label': t('Currency') });
  const capScopeSel = selectInput([
    { value: 'total', label: t('Total across all managed projects (recommended)') },
    { value: 'per_project', label: t('Per project separately') },
  ], state.capScope, (v) => { state.capScope = v; }, { 'aria-label': t('Multi-project scope') });

  /* ---- Period chooser (native radio cards: 4 exclusive options) ---- */
  const periodChoices = [
    { value: 'daily', label: t('Daily'), desc: t('Resets every day') },
    { value: 'weekly', label: t('Weekly'), desc: t('Choose reset weekday') },
    { value: 'monthly', label: t('Monthly'), desc: t('Choose start day (e.g., 1st–month end)') },
    { value: 'custom', label: t('Custom cycle'), desc: t('Every N days from a start date') },
    { value: 'wtu_cycle', label: t('With GE weekly quota reset'), desc: t('Same time the Gemini Enterprise weekly quota refills') },
  ];
  const periodRadios = new Map();
  let syncPeriodUI = () => {};
  let schedulePreview = () => {};

  const periodFieldset = h('fieldset', { class: 'period-fieldset' },
    h('legend', { class: 'field-label' }, t('Reset period')),
    h('div', { class: 'period-grid' }, periodChoices.map((c) => {
      const id = `${uid}-p-${c.value}`;
      const radio = h('input', {
        id, type: 'radio', name: `${uid}-period`, value: c.value,
        checked: state.period === c.value ? true : null,
      });
      radio.addEventListener('change', () => {
        if (!radio.checked) return;
        state.period = c.value;
        if (state.period === 'custom' && !state.cycleStart) state.cycleStart = todayIsoInZone(state.tz);
        syncPeriodUI();
        schedulePreview();
      });
      periodRadios.set(c.value, radio);
      return h('label', { class: ['wb-pick', 'period-card'], for: id },
        radio,
        h('span', { class: 'wb-pick-text' },
          h('span', { class: 'wb-pick-name' }, c.label),
          h('span', { class: 'wb-pick-what' }, c.desc)));
    })));

  /* ---- Contextual period controls ---- */
  const weekdaySel = selectInput(
    WEEKDAYS.map((d, i) => ({ value: String(i), label: t(d) })),
    String(state.weekday),
    (v) => { state.weekday = Number(v); schedulePreview(); },
    { 'aria-label': t('Reset weekday') });
  const monthDaySel = selectInput(
    monthDayOptions(),
    String(state.day),
    (v) => { state.day = Number(v); schedulePreview(); },
    { 'aria-label': t('Monthly start day') });
  const cycleDaysIn = textInput({
    value: String(state.cycleDays),
    type: 'number',
    attrs: { min: 1, max: 92, step: 1, inputmode: 'numeric', 'aria-label': t('Cycle length (days)') },
    onInput: (v) => {
      const n = Number(v);
      if (Number.isInteger(n) && n >= 1 && n <= 92) {
        state.cycleDays = n;
        syncCycleChips();
        schedulePreview();
      }
    },
  });
  const cycleChipsHost = h('div', { class: 'chips' });
  function syncCycleChips() {
    mount(cycleChipsHost, [7, 14, 30].map((d) => h('button', {
      type: 'button',
      class: 'chip',
      'aria-pressed': state.cycleDays === d ? 'true' : 'false',
      onclick: () => {
        state.cycleDays = d;
        cycleDaysIn.value = String(d);
        syncCycleChips();
        schedulePreview();
      },
    }, t('{n} days', { n: fmt.int(d) }))));
  }
  syncCycleChips();

  const cycleStartIn = textInput({
    value: state.cycleStart,
    type: 'date',
    attrs: { 'aria-label': t('Start date') },
    onInput: (v) => {
      state.cycleStart = String(v || '').trim();
      schedulePreview();
    },
  });
  const timeIn = textInput({
    value: state.at,
    attrs: { placeholder: '00:00', maxlength: 5, inputmode: 'numeric', 'aria-label': t('Reset time') },
    onInput: (v) => {
      state.at = String(v || '').trim();
      schedulePreview();
    },
  });
  const tzSel = selectInput(tzChoices(workspaceTz, state.tz), state.tz, (v) => {
    state.tz = v;
    schedulePreview();
  }, { 'aria-label': t('Reset time zone') });

  const weekdayField = field({ label: t('Reset weekday'), help: t('The day of the week each new cap period begins.'), control: weekdaySel });
  const monthDayField = field({ label: t('Monthly start day'), help: t('If a month has fewer days (e.g., Feb), the period starts on its last day.'), control: monthDaySel });
  const cycleDaysField = field({ label: t('Cycle length (days)'), help: t('From 1 to 92 days.'), control: h('div', { class: 'stack-sm' }, cycleDaysIn, cycleChipsHost) });
  const cycleStartField = field({ label: t('Start date'), help: t('Cycles repeat every N days anchored to this date.'), control: cycleStartIn });
  const timeField = field({ label: t('Reset time'), help: t('HH:MM in the reset time zone'), control: timeIn });
  const tzField = field({ label: t('Reset time zone'), control: tzSel });

  const scheduleControls = h('div', { class: 'period-controls' },
    weekdayField, monthDayField, cycleDaysField, cycleStartField, timeField, tzField);

  /* ---- GE weekly quota alignment (period = wtu_cycle) ---- */
  const wtuEditionSel = selectInput([
    { value: 'auto', label: t('Automatic (the pool developers use)') },
    { value: 'plus', label: 'Enterprise Plus' },
    { value: 'standard', label: 'Enterprise Standard' },
  ], state.wtuEdition, (v) => { state.wtuEdition = v; schedulePreview(); }, { 'aria-label': t('License edition') });
  const wtuAnchorIn = textInput({
    value: state.wtuAnchor,
    mono: true,
    placeholder: t('Empty = Caps API hub project'),
    attrs: { autocomplete: 'off', spellcheck: 'false', 'aria-label': t('Project of the GE quota') },
    onInput: (v) => { state.wtuAnchor = String(v || '').trim().toLowerCase(); schedulePreview(); },
  });
  const wtuControls = h('div', { class: 'stack' },
    banner({
      tone: 'info', iconName: 'info',
      title: t('Caps follow the Gemini Enterprise weekly quota'),
      text: t('Google refills the weekly Antigravity quota of a Gemini Enterprise project on its own schedule, and that schedule cannot be changed. With this option every person\u2019s cap and every group cap reset at that same moment, so a person\u2019s cap never resets on a different day than the shared quota.'),
    }),
    h('div', { class: 'field-row' },
      field({ label: t('License edition'), help: t('Which weekly quota to follow when the project has both editions.'), control: wtuEditionSel }),
      field({ label: t('Project of the GE quota'), help: t('The Gemini Enterprise project whose weekly quota sets the reset time.'), control: wtuAnchorIn })));

  /* ---- Advanced window disclosure (Rolling / Legacy 90-day) ---- */
  const windowChoices = [
    { value: 'calendar', label: t('Calendar (fixed reset)'), desc: t('Usage resets cleanly on schedule; over-cap users stay blocked until reset and resume automatically.') },
    { value: 'rolling', label: t('Rolling'), desc: t('Continuous trailing window; usage drops off continuously with no fixed reset time.') },
  ];
  const windowRadios = new Map();
  const rolling90Radio = h('input', {
    id: `${uid}-w-all`, type: 'radio', name: `${uid}-window`, value: 'all',
    checked: state.period === 'all' ? true : null,
  });
  rolling90Radio.addEventListener('change', () => {
    if (!rolling90Radio.checked) return;
    state.period = 'all';
    state.window = 'rolling';
    periodRadios.forEach((r) => { r.checked = false; });
    syncPeriodUI();
    schedulePreview();
  });
  const advancedDetails = h('details', { class: 'period-advanced', open: (state.window === 'rolling' || state.period === 'all') ? true : null },
    h('summary', { class: 'period-advanced-summary' }, t('Advanced window options')),
    h('div', { class: 'period-advanced-body' },
      h('fieldset', { class: 'period-fieldset' },
        h('legend', { class: 'field-label' }, t('Window calculation')),
        h('div', { class: 'period-window-list' },
          ...windowChoices.map((w) => {
            const id = `${uid}-w-${w.value}`;
            const radio = h('input', {
              id, type: 'radio', name: `${uid}-window`, value: w.value,
              checked: state.period !== 'all' && state.window === w.value ? true : null,
            });
            radio.addEventListener('change', () => {
              if (!radio.checked) return;
              if (state.period === 'all') {
                state.period = 'monthly';
                const monthlyRadio = periodRadios.get('monthly');
                if (monthlyRadio) monthlyRadio.checked = true;
              }
              state.window = w.value;
              syncPeriodUI();
              schedulePreview();
            });
            windowRadios.set(w.value, radio);
            return h('label', { class: ['wb-pick', 'period-card'], for: id },
              radio,
              h('span', { class: 'wb-pick-text' },
                h('span', { class: 'wb-pick-name' }, w.label),
                h('span', { class: 'wb-pick-what' }, w.desc)));
          }),
          h('label', { class: ['wb-pick', 'period-card'], for: `${uid}-w-all` },
            rolling90Radio,
            h('span', { class: 'wb-pick-text' },
              h('span', { class: 'wb-pick-name' }, t('Last 90 days (rolling)')),
              h('span', { class: 'wb-pick-what' }, t('Evaluate usage across the trailing 90 days with no fixed reset.'))))))));

  /* ---- Live Period Preview (aria-live="polite", debounced 250ms, no interstitial "Loading...") ---- */
  const previewBox = h('div', { class: 'period-preview', role: 'status', 'aria-live': 'polite' });
  let previewTimer = null;
  let previewAbort = null;

  function previewDraftPolicy() {
    return {
      period: state.period,
      window: state.window,
      resetTimezone: state.tz,
      resetWeekday: state.weekday,
      resetDay: state.day,
      cycleDays: state.cycleDays,
      cycleStart: state.cycleStart,
      resetTime: state.at,
    };
  }

  function renderPreview(data) {
    const draft = previewDraftPolicy();
    const rows = [];
    if (draft.period === 'wtu_cycle') {
      const live = data && String(data.source || '').startsWith('wtu_');
      draft.nextReset = live && data.periods && data.periods[0] ? data.periods[0].end : null;
      rows.push(h('div', { class: 'period-preview-head' }, resetText(draft)));
      rows.push(h('div', { class: 'period-preview-note' }, live
        ? t('Following the {edition} weekly quota of {project}.', { edition: data.edition === 'standard' ? 'Enterprise Standard' : 'Enterprise Plus', project: data.anchorProject || DASH })
        : t('No weekly quota activity found yet, so caps reset weekly on the calendar until the quota clock is known.')));
    } else {
      rows.push(h('div', { class: 'period-preview-head' }, resetText(draft)));
    }
    const list = (data && Array.isArray(data.periods)) ? data.periods : [];
    // WTU cycle boundaries are absolute instants from the pool clock: render them in the zone being edited (the
    // header's zone), never the UTC an older BFF reported (QA WS4-02).
    const zone = draft.period === 'wtu_cycle' ? (state.tz || (data && data.timezone)) : ((data && data.timezone) || state.tz);
    if (data && data.rolling) {
      if (list[0] && list[0].start) {
        rows.push(h('div', { class: 'period-preview-row' },
          h('span', { class: 'period-preview-label' }, t('Current window')),
          h('span', { class: 'period-preview-val' }, `${fmt.dateTimeDay(list[0].start, zone)} \u2013 ${t('Now')}`)));
      }
      rows.push(h('div', { class: 'period-preview-note' }, t('Rolling window: access resumes once usage in the trailing window drops below the cap.')));
    } else {
      if (list[0] && list[0].start && list[0].end) {
        rows.push(h('div', { class: 'period-preview-row' },
          h('span', { class: 'period-preview-label' }, t('Current period')),
          h('span', { class: 'period-preview-val' }, `${fmt.dateTimeDay(list[0].start, zone)} \u2013 ${fmt.dateTimeDay(list[0].end, zone)}`)));
      }
      if (list[1] && list[1].start && list[1].end) {
        rows.push(h('div', { class: 'period-preview-row' },
          h('span', { class: 'period-preview-label' }, t('Next period')),
          h('span', { class: 'period-preview-val' }, `${fmt.dateTimeDay(list[1].start, zone)} \u2013 ${fmt.dateTimeDay(list[1].end, zone)}`)));
      }
      rows.push(h('div', { class: 'period-preview-note' }, t('When a user reaches the cap, access is suspended until the next reset and restored automatically then.')));
    }
    mount(previewBox, rows);
  }

  async function fetchPreview() {
    if (previewAbort) previewAbort.abort();
    const at = String(state.at || '').trim();
    if (!/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(at)) return;
    if (state.period === 'custom' && state.window === 'calendar' && state.cycleStart && !/^\d{4}-\d{2}-\d{2}$/.test(state.cycleStart)) return;
    previewAbort = new AbortController();
    const params = {
      period: state.period,
      window: state.window,
      tz: state.tz,
      at,
      weekday: String(state.weekday),
      day: String(state.day),
      cycleDays: String(state.cycleDays),
      cycleStart: state.cycleStart || '',
    };
    if (state.period === 'wtu_cycle') {
      params.wtuEdition = state.wtuEdition;
      params.wtuAnchorProject = state.wtuAnchor;
    }
    try {
      const res = await api.get('/api/v1/governance/antigravity/period-preview', params, { signal: previewAbort.signal });
      if (res && res.data) renderPreview(res.data);
    } catch (e) {
      if (!isAbort(e)) renderPreview(null);
    }
  }

  schedulePreview = () => {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(fetchPreview, 250);
  };

  syncPeriodUI = () => {
    const cal = state.window === 'calendar' && state.period !== 'all';
    weekdayField.hidden = !(cal && state.period === 'weekly');
    monthDayField.hidden = !(cal && state.period === 'monthly');
    cycleDaysField.hidden = state.period !== 'custom';
    cycleStartField.hidden = !(cal && state.period === 'custom');
    const wtu = state.period === 'wtu_cycle';
    timeField.hidden = !cal || wtu;
    tzField.hidden = !cal || wtu;
    scheduleControls.hidden = wtu || (!cal && state.period !== 'custom');
    wtuControls.hidden = !wtu;
  };
  syncPeriodUI();

  const quotaToggle = quotaToggleField({
    checked: state.excludeIncludedQuota,
    supported: toggleSupported,
    onChange: (v) => { state.excludeIncludedQuota = v; },
  });
  const groupFields = groupWarningFields(policy, features);
  const priceInfo = priceInfoBlock(pricing, ccyOf(policy));
  const err = h('div', { class: 'field-error' });
  const save = button({ label: t('Save policy'), variant: 'primary' });
  renderCost();
  fetchPreview();

  const polSection = ({ iconName, title, tag = null, children }) => h('section', { class: 'ag-pol-sec' },
    h('div', { class: 'ag-pol-sec-head' },
      h('span', { class: 'ag-pol-sec-ico', 'aria-hidden': 'true' }, icon(iconName, { size: 14 })),
      h('span', { class: 'ag-pol-sec-title' }, title),
      tag),
    h('div', { class: 'ag-pol-sec-body' }, ...children));

  /* ---- Scope tabs: default policy | per person | per group | per project ---- */
  // Modal owns its own AbortController so background page rerenders never abort in-modal list reloads (DEF-02).
  const modalAbort = new AbortController();
  const modalCtx = { ...ctx, signal: modalAbort.signal };
  const scopePanels = { default: null, users: null, groups: null, projects: null };
  const scopeHost = h('div', { class: 'stack' });
  const basicPanel = h('div', { class: 'stack' });
  const scopeNote = h('div', { class: 'cell-sub' });
  const showScope = (key) => {
    if (key === 'default') {
      mount(scopeHost, basicPanel);
      scopeNote.textContent = t('Default caps apply to everyone without a group or individual cap. The reset schedule set here applies to every cap.');
    } else {
      if (!scopePanels[key]) {
        scopePanels[key] = key === 'users' ? policyUsersPanel(modalCtx, policy)
          : key === 'groups' ? policyGroupsPanel(modalCtx, policy) : policyProjectsPanel(modalCtx, policy);
      }
      mount(scopeHost, scopePanels[key]);
      scopeNote.textContent = t('Changes in this tab are saved from each row. They reset on the schedule of the default policy: {reset}', { reset: resetText(policy) });
    }
    save.hidden = key !== 'default';
  };
  const scopeTabs = segmented([
    { value: 'default', label: t('Default policy') },
    { value: 'users', label: t('Per person') },
    { value: 'groups', label: t('Per group') },
    { value: 'projects', label: t('Per project') },
  ], 'default', (v) => showScope(v), { label: t('Cap scope') });

  const m = openModal({
    title: t('Edit cap policy'),
    subtitle: t('Set the default, per-person, per-group and per-project caps in one place.'),
    wide: true,
    body: (el) => append(el, [scopeTabs, scopeNote, scopeHost]),
    footer: (el) => append(el, [button({ label: t('Close'), onClick: () => m.close() }), save]),
    onClose: () => {
      clearTimeout(previewTimer);
      if (previewAbort) previewAbort.abort();
      modalAbort.abort();
    },
  });
  append(basicPanel, [
      polSection({
        iconName: 'gauge',
        title: t('Default per-user limits'),
        tag: badge(t('Default: No limit (applied only when set)'), 'info', { size: 'sm' }),
        children: [
          h('div', { class: 'field-row' },
            field({ label: t('Cost cap per person'), help: t('0 = No limit (unlimited)'), control: costHost }),
            field({ label: t('Currency'), control: currencySel })),
          h('div', { class: 'field-row' },
            field({ label: t('Token cap per user'), help: t('0 = No limit (unlimited)'), control: tokenIn }),
            field({ label: t('Request cap per user'), help: t('0 = No limit (unlimited)'), control: reqIn })),
        ],
      }),
      polSection({
        iconName: 'box',
        title: t('Services'),
        children: [policyServicesField(policy, features, state)],
      }),
      groupFields ? polSection({ iconName: 'users', title: t('Groups and warnings'), children: [groupFields.el] }) : null,
      polSection({
        iconName: 'layers',
        title: t('Billing & project scope'),
        children: [
          quotaToggle,
          field({
            label: t('Multi-project scope'),
            help: t('Total sums usage across all managed projects into one cap.'),
            control: capScopeSel,
          }),
        ],
      }),
      polSection({
        iconName: 'calendar',
        title: t('Settlement cycle & reset'),
        children: [
          periodFieldset,
          scheduleControls,
          wtuControls,
          previewBox,
          advancedDetails,
          priceInfo,
        ],
      }),
      err]);
  showScope('default');
  save.addEventListener('click', async () => {
    err.textContent = '';
    const tc = Number(tokenIn.value);
    const rc = Number(reqIn.value);
    if (!Number.isInteger(tc) || tc < 0 || !Number.isInteger(rc) || rc < 0) { err.textContent = t('Caps must be whole numbers of zero or more.'); return; }
    if (!cost.valid()) { err.textContent = t('The cost cap must be a number of zero or more.'); return; }
    const needsTime = state.window === 'calendar' && state.period !== 'all' && state.period !== 'wtu_cycle';
    const rawAt = String(timeIn.value || '').trim();
    const at = needsTime ? rawAt : (/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(rawAt) ? rawAt : (policy.resetTime || '00:00'));
    if (needsTime && !/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(at)) { err.textContent = t('Enter the reset time as HH:MM, for example 09:00.'); return; }
    const cDays = Number(cycleDaysIn.value);
    if (state.period === 'custom' && (!Number.isInteger(cDays) || cDays < 1 || cDays > 92)) {
      err.textContent = t('Enter a cycle length from 1 to 92 days.');
      return;
    }
    const cStart = String(cycleStartIn.value || '').trim();
    if (state.period === 'custom' && state.window === 'calendar' && cStart && !/^\d{4}-\d{2}-\d{2}$/.test(cStart)) {
      err.textContent = t('Enter a valid start date (YYYY-MM-DD).');
      return;
    }
    const values = {
      token_cap: tc, request_cap: rc, cost_cap: cost.read() || 0, currency: state.currency,
      cap_scope: state.capScope,
      period: state.period, window: state.window, reset_timezone: state.tz, reset_weekday: state.weekday,
      reset_day: state.day, cycle_days: Number.isInteger(cDays) && cDays >= 1 && cDays <= 92 ? cDays : state.cycleDays,
      cycle_start: state.period === 'custom' ? cStart : (savedCycleStart || ''),
      reset_time: at, cap_model: state.model,
    };
    if (state.period === 'wtu_cycle') {
      if (state.wtuAnchor && !/^(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}:)?[a-z][a-z0-9-]{4,61}[a-z0-9]$/.test(state.wtuAnchor)) {
        err.textContent = t('Enter a valid project ID, or leave it empty.');
        return;
      }
      values.window = 'calendar';
      values.wtu_edition = state.wtuEdition;
      values.wtu_anchor_project = state.wtuAnchor;
    }
    if (toggleSupported) values.exclude_included_quota = state.excludeIncludedQuota;
    if (features.policyPreview) {
      if (!state.services.length) { err.textContent = t('Select at least one service.'); return; }
      Object.entries(SERVICE_SETTING).forEach(([service, key]) => { values[key] = state.services.includes(service); });
      if (features.serviceAccountCaps) values.service_account_caps = state.accounts;
    }
    const extra = groupFields ? groupFields.read() : { values: {} };
    if (extra.error) { err.textContent = extra.error; return; }
    await savePolicy(ctx, m, save, err, { ...values, ...extra.values });
  });
}

/* ------------------------------------------------------------------ per-person cost cap */

function defaultCostLabel(policy, ccy) {
  return t('Default ({v})', { v: policy.costCap ? fmt.currency(policy.costCap, ccy) : t('no cost cap') });
}

async function editPersonBudget(ctx, s, user) {
  const policy = s.policy || {};
  const rule = user.exception;
  const isLimit = rule && rule.type === 'limit';
  const own = isLimit && isNum(rule.paidBudget) ? rule.paidBudget : null;
  const state = { mode: own === null ? 'default' : (own === 0 ? 'credits' : 'limit') };
  const fallback = isNum(policy.paidBudgetMonth) && policy.paidBudgetMonth > 0 ? policy.paidBudgetMonth : 100;
  const amountIn = textInput({ value: String(own || fallback), type: 'number', attrs: { min: 0, step: 10 } });
  amountIn.hidden = state.mode !== 'limit';
  const seg = segmented([
    { value: 'default', label: t('Default ({v})', { v: budgetText(policy.paidBudgetMonth) }) },
    { value: 'credits', label: t('Credits only') },
    { value: 'limit', label: t('Individual limit') },
  ], state.mode, (v) => { state.mode = v; amountIn.hidden = v !== 'limit'; });
  const c = user.credit;
  const usage = c ? t('Paid this month {p} \u00b7 free credit this week {f} of {w}', { p: usd(c.paidMonth), f: usd(c.freeUsedWeek), w: usd(c.creditWeek) }) : null;
  const err = h('div', { class: 'field-error' });
  const save = button({ label: t('Save'), variant: 'primary' });
  const m = openModal({
    title: t('Paid budget for {email}', { email: user.email }),
    subtitle: t('Default for everyone: {v}', { v: budgetText(policy.paidBudgetMonth) }),
    body: (el) => append(el, [
      rule && !isLimit ? banner({ tone: 'info', text: t('This person has an exception rule ({rule}). Saving an individual budget replaces it.', { rule: capRuleText(rule) }) }) : null,
      field({ label: t('Paid budget per month (USD)'), help: usage, control: h('div', { class: 'stack-sm' }, seg, amountIn) }),
      autoRunNote(policy), err]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), save]),
  });
  save.addEventListener('click', async () => {
    err.textContent = '';
    let amount = null;
    if (state.mode === 'credits') amount = 0;
    if (state.mode === 'limit') {
      amount = amountIn.value.trim() === '' ? NaN : Number(amountIn.value);
      if (!Number.isFinite(amount) || amount < 0) { err.textContent = t('Enter the paid budget as a number of zero or more.'); return; }
    }
    setBusy(save, true, t('Saving'));
    try {
      const keepOther = isLimit && (isNum(rule.tokenCap) || isNum(rule.requestCap) || isNum(rule.creditMonth) || isNum(rule.costCap));
      let res = null;
      if (amount === null && !keepOther) {
        if (isLimit) res = await postConfirmed('/api/v1/governance/antigravity/exceptions/delete', { email: user.email });
      } else {
        res = await postConfirmed('/api/v1/governance/antigravity/exceptions', {
          email: user.email, type: 'limit', scope: isLimit && rule.scope === 'period' ? 'period' : 'permanent',
          tokenCap: isLimit ? rule.tokenCap : null, requestCap: isLimit ? rule.requestCap : null,
          costCap: isLimit ? rule.costCap : null, creditMonth: isLimit ? rule.creditMonth : null, paidBudget: amount,
          note: isLimit && rule.note ? rule.note : t('Individual paid budget'),
        });
      }
      if (!res && (amount !== null || keepOther || isLimit)) { setBusy(save, false); return; }   // cancelled
      const run = res && res.data && res.data.run;
      const baseText = amount === null ? t('{email} uses the default budget.', { email: user.email }) : t('{email}: {v}', { email: user.email, v: budgetText(amount) });
      const runNote = enforcementRunNote(run);
      toast({
        title: t('Paid budget saved'),
        text: runNote ? `${baseText} ${runNote}` : baseText,
        tone: run && run.error ? 'warning' : 'success',
        timeout: runNote ? 9000 : 4800,
      });
      scheduleJobRefresh(ctx, run);
      m.close();
      ctx.rerender();
    } catch (e) {
      setBusy(save, false);
      showInlineWriteError(err, e);
    }
  });
}

async function editPersonCap(ctx, s, user) {
  if (isCredit(s.policy)) { editPersonBudget(ctx, s, user); return; }
  const policy = s.policy || {};
  const ccy = ccyOf(policy);
  const rule = user.exception;
  const isLimit = rule && rule.type === 'limit';
  const ownCost = isLimit && isNum(rule.costCap) ? rule.costCap : null;
  const picker = amountPicker({ value: ownCost || 0, currency: ccy, pricing: policy.pricing, allowDefault: true, isDefault: ownCost === null, defaultLabel: defaultCostLabel(policy, ccy) });
  // QA WS1-16: expose multi-project scope and per-project cap overrides directly in the Per-user cap modal.
  let capScopeVal = isLimit && (rule.capScope === 'total' || rule.capScope === 'per_project') ? rule.capScope : '';
  const capScopeSel = selectInput([
    { value: '', label: t('Inherit default policy ({scope})', { scope: capScopeLabel(policy.capScope) }) },
    { value: 'total', label: t('Total across all managed projects') },
    { value: 'per_project', label: t('Per project separately') },
  ], capScopeVal, (v) => { capScopeVal = v; }, { 'aria-label': t('Multi-project scope') });
  const initProjectCaps = isLimit && rule.projectCaps && typeof rule.projectCaps === 'object' ? rule.projectCaps : {};
  const projCapsEd = projectCapsEditor(initProjectCaps, ccy);
  const projCapsDetails = h('details', { class: 'ag-details', open: Object.keys(initProjectCaps).length > 0 || Boolean(capScopeVal) },
    h('summary', null, t('Per-project caps & scope (optional)')),
    h('div', { class: 'stack' },
      field({ label: t('Multi-project scope'), control: capScopeSel }),
      field({ label: t('Per-project cap overrides'), help: t('Limit this person\'s spend or tokens within specific projects.'), control: projCapsEd.el })));
  const fineSupported = Boolean(((s && s.features) || (policy && policy.features) || {}).ruleActions);
  const fine = fineSupported ? personFineFields(rule, { currency: ccy, metered: policy.meteredServices || [] }) : null;
  const err = h('div', { class: 'field-error' });
  const save = button({ label: t('Save'), variant: 'primary' });
  const range = capPeriodText(policy);
  let usage = t('No estimated cost this period');
  if (isNum(user.estimatedCost)) {
    usage = range
      ? t('Estimated cost in the cap period {range}: {v}', { range, v: money(user.estimatedCost, ccy) })
      : t('Estimated cost this period: {v}', { v: money(user.estimatedCost, ccy) });
  }
  const m = openModal({
    title: t('Cost cap for {email}', { email: user.email }),
    subtitle: t('Default for everyone: {v}', { v: policy.costCap ? fmt.currency(policy.costCap, ccy) : t('no cost cap') }),
    body: (el) => append(el, [
      rule && !isLimit ? banner({ tone: 'info', text: t('This person has an exception rule ({rule}). Saving an individual cost cap replaces it.', { rule: capRuleText(rule) }) }) : null,
      field({ label: t('Cost cap for this person'), help: usage, control: picker }),
      fine ? fine.el : null,
      projCapsDetails,
      autoRunNote(policy), err]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), save]),
  });
  save.addEventListener('click', async () => {
    err.textContent = '';
    if (!picker.valid()) { err.textContent = t('The cost cap must be a number of zero or more.'); return; }
    const pCapsRes = projCapsEd.read();
    if (pCapsRes.error) { err.textContent = pCapsRes.error; return; }
    const fineVal = fine ? fine.read() : null;
    if (fineVal && fineVal.error) { err.textContent = fineVal.error; return; }
    const amount = picker.read();
    setBusy(save, true, t('Saving'));
    try {
      const hasStoredFine = Boolean(isLimit && !fineVal && (rule.onLimit || (Array.isArray(rule.meteredServices) && rule.meteredServices.length > 0)));
      const keepOther = isLimit && (isNum(rule.tokenCap) || isNum(rule.requestCap) || hasStoredFine);
      const hasFineCaps = Boolean(fineVal && (fineVal.serviceCaps || fineVal.onLimit || (Array.isArray(fineVal.meteredServices) && fineVal.meteredServices.length > 0)));
      const hasScope = Boolean(capScopeVal);
      const hasRule = amount !== null || keepOther || Boolean(pCapsRes.value) || hasFineCaps || hasScope;
      let res = null;
      if (!hasRule) {
        if (isLimit) res = await postConfirmed('/api/v1/governance/antigravity/exceptions/delete', { email: user.email });
      } else {
        const body = {
          email: user.email, type: 'limit', scope: isLimit && rule.scope === 'period' ? 'period' : 'permanent',
          tokenCap: isLimit ? rule.tokenCap : null, requestCap: isLimit ? rule.requestCap : null, costCap: amount,
          capScope: capScopeVal || null, projectCaps: pCapsRes.value || null,
          note: isLimit && rule.note ? rule.note : t('Individual cost cap'),
        };
        if (fineVal) {
          body.onLimit = fineVal.onLimit;
          body.meteredServices = fineVal.meteredServices;
          body.serviceCaps = fineVal.serviceCaps;
        }
        res = await postConfirmed('/api/v1/governance/antigravity/exceptions', body);
      }
      if (!res && (hasRule || isLimit)) { setBusy(save, false); return; }   // cancelled
      const run = res && res.data && res.data.run;
      const fineSummary = fineVal && fineVal.serviceCaps
        ? serviceNames(Object.keys(fineVal.serviceCaps))
        : (fineVal && fineVal.onLimit
          ? t(ON_LIMIT_LABELS[fineVal.onLimit] || String(fineVal.onLimit))
          : (fineVal && Array.isArray(fineVal.meteredServices) && fineVal.meteredServices.length
            ? serviceNames(fineVal.meteredServices)
            : (capScopeVal ? capScopeLabel(capScopeVal) : '')));
      const baseText = amount === null && !pCapsRes.value && !hasFineCaps && !hasScope
        ? t('{email} uses the default cap.', { email: user.email })
        : (amount === null
          ? (pCapsRes.value
            ? t('{email}: {n} project caps', { email: user.email, n: Object.keys(pCapsRes.value || {}).length })
            : (fineSummary ? `${user.email} \u00b7 ${fineSummary}` : user.email))
          : t('{email}: {v}', { email: user.email, v: amount ? fmt.currency(amount, ccy) : t('no cost cap') }));
      const runNote = enforcementRunNote(run);
      toast({
        title: t('Cost cap saved'),
        text: runNote ? `${baseText} ${runNote}` : baseText,
        tone: run && run.error ? 'warning' : 'success',
        timeout: runNote ? 9000 : 4800,
      });
      scheduleJobRefresh(ctx, run);
      m.close();
      rerenderFresh(ctx);
    } catch (e) {
      setBusy(save, false);
      showInlineWriteError(err, e);
    }
  });
}


/* ------------------------------------------------------------------ coding agents in the cloud */

const KIND_LABELS = { read: 'Read', change: 'Change' };

/** Google Cloud API calls that coding agents made with users' credentials. */
function agentActivityCard(ctx) {
  const host = h('div', null, skeleton('table'));
  const c = card({
    title: t('Agent activity in your cloud'),
    subtitle: t('Google Cloud API calls that coding agents made with user credentials \u00b7 {range}', { range: rangeText() }),
    body: host, flush: true,
    source: 'cloudaudit data_access + activity (user agent "agent-name/...")',
  });
  load(host, () => api.get('/api/v1/governance/antigravity/agent-activity', rangeParams(), { signal: ctx.signal }), (res) => {
    const d = res.data || {};
    const k = d.kpis || {};
    const calls = k.calls || {};
    if (calls.value === 0) {
      mount(host, emptyState({ icon: 'terminal', title: t('No agent activity in this period'), body: t('Calls appear here when a coding agent runs Google Cloud commands (gcloud, bq, client libraries) in this project.'), compact: true }));
      return;
    }
    const kindBadge = (kind) => badge(t(KIND_LABELS[kind] || kind || 'Read'), kind === 'change' ? 'warning' : 'neutral', { size: 'sm' });
    mount(host,
      h('div', { class: 'kpi-grid agent-kpis' },
        kpi({ label: t('API calls'), value: fmt.int(calls.value), meta: (d.byAgent || []).length ? h('span', null, (d.byAgent || []).map((a) => `${a.agent} ${fmt.int(a.calls)}`).join(' \u00b7 ')) : null }),
        kpi({ label: t('Users'), value: fmt.int(k.users) }),
        kpi({ label: t('Changes'), value: fmt.int(k.changes), tip: t('Calls recorded in admin activity logs (resources created, updated or deleted).') }),
        kpi({ label: t('Errors'), value: fmt.int(k.errors) })),
      h('div', { class: 'grid agent-tables' },
        h('div', { class: 'span-6' }, dataTable({
          title: t('By user'), searchable: false, pageSize: 6,
          columns: [
            { key: 'email', label: t('User'), render: (r) => userCell(r.email, (r.agents || []).join(', ')) },
            { key: 'calls', label: t('API calls'), align: 'num', format: fmt.int },
            { key: 'changes', label: t('Changes'), align: 'num', format: fmt.int },
            { key: 'lastSeen', label: t('Last call'), render: (r) => (r.lastSeen ? fmt.relative(r.lastSeen) : DASH), value: (r) => r.lastSeen },
          ],
          rows: d.byUser, initialSort: { key: 'calls', dir: 'desc' },
          onRowClick: (r) => r.uid && openUserDrawer(r.uid, { email: r.email }),
        })),
        h('div', { class: 'span-6' }, dataTable({
          title: t('Most called APIs'), searchable: false, pageSize: 6,
          columns: [
            { key: 'method', label: t('API'), render: (r) => h('div', { class: 'cell-stack' }, h('span', { class: ['cell-main', 'truncate'], title: r.method }, apiMethodLabel(r.method)), h('span', { class: 'cell-sub' }, r.service)) },
            { key: 'kind', label: t('Type'), render: (r) => kindBadge(r.kind) },
            { key: 'calls', label: t('Calls'), align: 'num', format: fmt.int },
            { key: 'errors', label: t('Errors'), align: 'num', format: fmt.int },
          ],
          rows: d.byApi, initialSort: { key: 'calls', dir: 'desc' },
        }))),
      dataTable({
        title: t('Recent agent calls'), pageSize: 8, exportName: 'agent-activity',
        columns: [
          { key: 'time', label: t('Time'), render: (r) => fmt.dateTime(r.time, true), value: (r) => r.time },
          { key: 'email', label: t('User'), render: (r) => userCell(r.email, r.agent, { compact: true }) },
          { key: 'method', label: t('API'), render: (r) => h('span', { class: ['truncate'], title: `${r.service || ''} ${r.method || ''}` }, apiMethodLabel(r.method)) },
          { key: 'kind', label: t('Type'), render: (r) => kindBadge(r.kind) },
          { key: 'code', label: t('Result'), render: (r) => (r.code ? badge(t('Error {code}', { code: r.code }), 'danger', { size: 'sm' }) : badge(t('OK'), 'success', { size: 'sm' })), value: (r) => r.code || 0 },
        ],
        rows: d.recent, initialSort: { key: 'time', dir: 'desc' },
      }));
  }, { skeletonKind: 'table', signal: ctx.signal });
  return c;
}

/* ------------------------------------------------------------------ groups & bulk control */

function slugifyGroupId(raw) {
  const s = String(raw || '').trim().toLowerCase()
    .replace(/@.*$/, '')
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[^a-z0-9]+/, '')
    .replace(/-+/g, '-')
    .slice(0, 64);
  return s;
}

function parseEmailList(raw) {
  return [...new Set(String(raw || '').split(/[\s,;]+/).map((s) => s.trim().toLowerCase()).filter(Boolean))];
}

function priorityBadge(priority) {
  const p = isNum(priority) ? priority : 100;
  const cls = p <= 20 ? 'prio-high' : (p <= 100 ? 'prio-mid' : 'prio-low');
  return h('span', { class: ['agy-prio-badge', cls], title: t('Lower number wins when a user belongs to multiple groups') }, `#${fmt.int(p)}`);
}

function formatComparisonBadge(comp) {
  if (!comp || !comp.overall) return null;
  const parts = [];
  const fmtDim = (label, dim) => {
    if (!dim) return;
    if (dim.direction === 'unlimited') parts.push(`${label}: ${t('Unlimited')}`);
    else if (dim.direction === 'set') parts.push(`${label}: ${t('New limit')}`);
    else if (isNum(dim.deltaPct)) parts.push(`${label}: ${dim.deltaPct > 0 ? '+' : ''}${dim.deltaPct}%`);
  };
  fmtDim(t('Cost'), comp.cost);
  fmtDim(t('Tokens'), comp.tokens);
  fmtDim(t('Requests'), comp.requests);
  const detail = parts.join(' \u00b7 ');
  if (comp.overall === 'higher') {
    return h('span', { class: ['agy-delta-badge', 'higher'], title: detail || t('Higher than default policy') }, `\u25b2 ${t('Raised vs. default')}${detail ? ` (${detail})` : ''}`);
  }
  if (comp.overall === 'lower') {
    return h('span', { class: ['agy-delta-badge', 'lower'], title: detail || t('Lower than default policy') }, `\u25bc ${t('Lowered vs. default')}${detail ? ` (${detail})` : ''}`);
  }
  if (comp.overall === 'mixed') {
    return h('span', { class: ['agy-delta-badge', 'mixed'], title: detail || t('Mixed vs. default policy') }, `${t('Mixed vs. default')}${detail ? ` (${detail})` : ''}`);
  }
  return h('span', { class: ['agy-delta-badge', 'equal'], title: detail || t('Same as default policy') }, t('Same as default'));
}

function computeClientComparison(costVal, tokVal, reqVal, policy) {
  const p = policy || {};
  const cmp = (g, b) => {
    if (!isNum(g)) return null;
    const base = isNum(b) ? Number(b) : 0;
    if (base <= 0) return { direction: g > 0 ? 'set' : 'equal', deltaPct: null };
    if (g <= 0) return { direction: 'unlimited', deltaPct: null };
    const diff = g - base;
    if (Math.abs(diff) < 1e-9) return { direction: 'equal', deltaPct: 0 };
    return { direction: diff > 0 ? 'higher' : 'lower', deltaPct: Math.round(((g - base) / base) * 1000) / 10 };
  };
  const cost = cmp(costVal, p.costCap);
  const tokens = cmp(tokVal, p.tokenCap);
  const requests = cmp(reqVal, p.requestCap);
  const active = [cost, tokens, requests].filter(Boolean);
  if (!active.length) return null;
  const dirs = new Set(active.map((d) => d.direction));
  let overall = 'equal';
  if (dirs.has('higher') && dirs.has('lower')) overall = 'mixed';
  else if (dirs.has('higher') || dirs.has('unlimited')) overall = 'higher';
  else if (dirs.has('lower') || dirs.has('set')) overall = 'lower';
  return { overall, cost, tokens, requests };
}

function groupRuleCell(g, ccy) {
  const rule = g.capRule;
  if (g.blocked && (!rule || rule.type !== 'block')) {
    return h('div', { class: 'cell-stack' },
      badge(t('Blocked'), 'danger', { dot: true, size: 'sm' }),
      g.block && g.block.reason ? h('span', { class: 'cell-sub' }, serverText(g.block.reason)) : null);
  }
  if (!rule) {
    return h('span', { class: 'text-muted' }, t('Inherits default policy'));
  }
  if (rule.type === 'allow') {
    return h('div', { class: 'cell-stack' },
      badge(t('Always allow'), 'success', { size: 'sm' }),
      h('span', { class: 'cell-sub' }, t('Overrides default caps for all members')));
  }
  if (rule.type === 'block') {
    const projs = Array.isArray(rule.projects) ? rule.projects.filter(Boolean) : [];
    return h('div', { class: 'cell-stack' },
      h('div', { class: 'row wrap' },
        badge(t('Always block'), 'danger', { dot: true, size: 'sm' }),
        projs.length ? h('span', { class: ['quota-pill', 'mixed'], 'data-tip': projs.join(', ') }, t('{n} projects', { n: fmt.int(projs.length) })) : null),
      rule.note ? h('span', { class: 'cell-sub' }, serverText(rule.note)) : null);
  }
  const limits = [];
  if (isNum(rule.costCap)) limits.push(rule.costCap > 0 ? t('Cost {v}', { v: fmt.currency(rule.costCap, ccy) }) : t('Cost unlimited'));
  if (isNum(rule.tokenCap)) limits.push(rule.tokenCap > 0 ? t('Tokens {v}', { v: fmt.compact(rule.tokenCap) }) : t('Tokens unlimited'));
  if (isNum(rule.requestCap)) limits.push(rule.requestCap > 0 ? t('Requests {v}', { v: fmt.int(rule.requestCap) }) : t('Requests unlimited'));
  const badges = [
    badge(rule.pool === 'shared' ? t('Shared pool') : t('Per member'), rule.pool === 'shared' ? 'info' : 'neutral', { size: 'sm' }),
  ];
  if (rule.scope) {
    badges.push(badge(rule.scope === 'per_project' ? t('Per project') : t('Total'), 'neutral', { size: 'sm' }));
  }
  const projCapEntries = rule.projectCaps && typeof rule.projectCaps === 'object' ? Object.entries(rule.projectCaps) : [];
  if (projCapEntries.length) {
    const tip = projCapEntries.map(([pid, pc]) => {
      const pParts = [];
      if (isNum(pc && pc.costCap)) pParts.push(fmt.currency(pc.costCap, ccy));
      if (isNum(pc && pc.tokenCap)) pParts.push(`${fmt.compact(pc.tokenCap)} tok`);
      if (isNum(pc && pc.requestCap)) pParts.push(`${fmt.int(pc.requestCap)} req`);
      return `${pid}: ${pParts.join(' / ') || DASH}`;
    }).join(' \u00b7 ');
    badges.push(h('span', { class: ['quota-pill', 'regular'], 'data-tip': tip }, t('{n} project caps', { n: fmt.int(projCapEntries.length) })));
  }
  const delta = formatComparisonBadge(g.comparison);
  return h('div', { class: 'cell-stack' },
    h('div', { class: 'row wrap' }, h('span', { class: 'fw-600' }, limits.join(' \u00b7 ') || DASH), ...badges),
    delta);
}

const DRILL_TONES = ['accent', 'cyan', 'violet', 'emerald', 'info', 'warn'];

function normalizeModelList(rawList) {
  const map = new Map();
  (Array.isArray(rawList) ? rawList : []).forEach((m) => {
    if (!m || typeof m !== 'object') return;
    const id = String(m.model || m.id || m.name || '').trim();
    if (!id) return;
    const prev = map.get(id) || { model: id, tokens: 0, requests: 0, cost: 0, hasCost: false, rows: [] };
    prev.tokens += Number(m.tokens || m.totalTokens || 0);
    prev.requests += Number(m.requests || 0);
    const c = isNum(m.cost) ? m.cost : (isNum(m.spent) ? m.spent : (isNum(m.estimatedCost) ? m.estimatedCost : null));
    if (c !== null) { prev.cost += c; prev.hasCost = true; }
    prev.rows.push(m);
    map.set(id, prev);
  });
  return [...map.values()]
    .map((x) => ({ model: x.model, tokens: x.tokens, requests: x.requests, cost: x.hasCost ? x.cost : null, ...sumMetering(x.rows) }))
    .sort((a, b) => ((isNum(b.cost) ? b.cost : -1) - (isNum(a.cost) ? a.cost : -1)) || (b.tokens - a.tokens));
}

function drillModelBarsList(models, ccy, { emptyTitle = null, emptyBody = null } = {}) {
  const list = normalizeModelList(models);
  if (!list.length) {
    return emptyState({
      icon: 'cpu',
      compact: true,
      title: emptyTitle || t('No model usage recorded in this period'),
      body: emptyBody || null,
    });
  }
  const totCost = list.reduce((acc, m) => acc + (isNum(m.cost) ? m.cost : 0), 0);
  const totTok = list.reduce((acc, m) => acc + (m.tokens || 0), 0);
  const useCost = totCost > 0;
  const maxVal = Math.max(...list.map((m) => (useCost ? (m.cost || 0) : (m.tokens || 0))), 1e-9);
  return h('div', { class: 'ag-drill-bars' }, list.map((m, idx) => {
    const val = useCost ? (m.cost || 0) : (m.tokens || 0);
    const share = useCost ? (totCost > 0 ? val / totCost : 0) : (totTok > 0 ? val / totTok : 0);
    const barPct = Math.max(2, Math.min(100, (val / maxVal) * 100));
    const tone = DRILL_TONES[idx % DRILL_TONES.length];
    const fill = h('span', { class: ['ag-drill-bar-fill', `tone-${tone}`] });
    fill.style.setProperty('--w', `${barPct}%`);
    const metaParts = [];
    if (m.tokens > 0) metaParts.push(t('{n} tokens', { n: fmt.compact(m.tokens) }));
    if (m.requests > 0) metaParts.push(t('{n} requests', { n: fmt.int(m.requests) }));
    const row = h('div', { class: 'ag-drill-bar-row' },
      h('div', { class: 'ag-drill-bar-head' },
        h('div', { class: 'ag-drill-bar-left' },
          h('span', { class: ['ag-drill-dot', `tone-${tone}`], 'aria-hidden': 'true' }),
          h('span', { class: 'ag-drill-model', title: m.model }, m.model),
          metaParts.length ? h('span', { class: 'ag-drill-meta' }, metaParts.join(' \u00b7 ')) : null),
        h('div', { class: 'ag-drill-bar-right' },
          h('span', { class: 'ag-drill-share' }, fmt.pct(share, 1)),
          h('span', { class: 'ag-drill-cost' }, isNum(m.cost) ? money(m.cost, ccy) : fmt.compact(m.tokens)))),
      h('div', { class: 'ag-drill-bar-track' }, fill),
      meteringLine(m));
    row.style.setProperty('--i', String(idx));
    return row;
  }));
}

function compactModelPills(models, ccy, maxShow = 3) {
  const list = normalizeModelList(models);
  if (!list.length) return h('span', { class: 'text-muted' }, DASH);
  return h('div', { class: 'ag-mini-models' },
    ...list.slice(0, maxShow).map((m) => h('span', { class: 'ag-mini-model', title: `${m.model}${isNum(m.cost) ? ` · ${money(m.cost, ccy)}` : ''}${m.tokens ? ` · ${fmt.compact(m.tokens)}` : ''}` },
      h('span', { class: 'ag-mini-model-name' }, m.model),
      h('span', { class: 'ag-mini-model-val' }, isNum(m.cost) ? money(m.cost, ccy) : fmt.compact(m.tokens)))),
    list.length > maxShow ? h('span', { class: 'ag-mini-model more', title: list.slice(maxShow).map((m) => m.model).join(', ') }, `+${list.length - maxShow}`) : null);
}

/** Resolves group models and per-member usage with BFF fields + client-side status.users fallback. */
function resolveGroupDrilldown(g, statusUsers = []) {
  const byEmail = new Map();
  (Array.isArray(statusUsers) ? statusUsers : []).forEach((u) => {
    const em = String((u && u.email) || '').trim().toLowerCase();
    if (em) byEmail.set(em, u);
  });

  const detailByEmail = new Map();
  (Array.isArray(g.memberDetails) ? g.memberDetails : []).forEach((d) => {
    const em = String((d && d.email) || '').trim().toLowerCase();
    if (em) detailByEmail.set(em, d);
  });

  const usageByEmail = new Map();
  (Array.isArray(g.memberUsage) ? g.memberUsage : []).forEach((m) => {
    const em = String((m && m.email) || '').trim().toLowerCase();
    if (em) usageByEmail.set(em, m);
  });

  const allEmails = new Set([
    ...usageByEmail.keys(),
    ...detailByEmail.keys(),
    ...(Array.isArray(g.effectiveMembers) ? g.effectiveMembers : []).map((x) => String(x || '').trim().toLowerCase()).filter(Boolean),
  ]);

  const rows = [...allEmails].map((em) => {
    const u = byEmail.get(em);
    const d = detailByEmail.get(em);
    const mu = usageByEmail.get(em);
    const util = (mu && isNum(mu.utilizationPct)) ? mu.utilizationPct
      : ((d && isNum(d.utilizationPct)) ? d.utilizationPct
        : (u && isNum(u.utilizationPct) ? u.utilizationPct
          : (u && isNum(u.capUtilization) ? u.capUtilization * 100
            : (u && isNum(u.capUsage) ? u.capUsage * 100 : null))));
    const rawModels = (mu && Array.isArray(mu.models) && mu.models.length) ? mu.models
      : ((d && Array.isArray(d.models) && d.models.length) ? d.models
        : ((u && Array.isArray(u.byModel)) ? u.byModel : []));
    const models = normalizeModelList(rawModels);
    const tokens = (mu && isNum(mu.tokens)) ? mu.tokens
      : ((d && isNum(d.tokens)) ? d.tokens : (u && isNum(u.tokens) ? u.tokens : 0));
    const requests = (mu && isNum(mu.requests)) ? mu.requests
      : ((d && isNum(d.requests)) ? d.requests : (u && isNum(u.requests) ? u.requests : 0));
    const cost = (mu && isNum(mu.cost)) ? mu.cost
      : ((mu && isNum(mu.estimatedCost)) ? mu.estimatedCost
        : ((d && isNum(d.estimatedCost)) ? d.estimatedCost
          : (u && isNum(u.estimatedCost) ? u.estimatedCost : 0)));
    return {
      uid: (mu && mu.uid) || (d && d.uid) || (u && u.uid) || null,
      email: em,
      principalType: (mu && mu.principalType) || (d && d.principalType) || (u && u.principalType) || null,
      protected: Boolean((mu && mu.protected) || (d && d.protected) || (u && u.protected)),
      protectedReason: (mu && mu.protectedReason) || (u && u.protectedReason) || null,
      onLimit: (d && d.onLimit) || (u && u.onLimit) || null,
      effectiveSource: (d && d.effectiveSource) || (u && u.effectiveSource) || 'policy',
      ruleSource: (d && d.ruleSource) || (u && u.ruleSource) || 'policy',
      matchedGroupId: (d && d.matchedGroupId) || (u && u.matchedGroupId) || null,
      matchedGroupName: (d && d.matchedGroupName) || (u && u.matchedGroupName) || null,
      matchedGroupPriority: (d && d.matchedGroupPriority) || (u && u.matchedGroupPriority) || null,
      comparedToDefault: (d && d.comparedToDefault) || (u && u.comparedToDefault) || null,
      utilizationPct: util,
      tokens,
      requests,
      estimatedCost: cost,
      models,
      // Of the same row as the tokens: a status row covers the cap period, which can be another range.
      ...sumMetering([mu || u]),
      status: (mu && mu.status) || (d && d.status) || (u && u.state) || 'ELIGIBLE',
    };
  });

  let models = normalizeModelList(g.models);
  if (!models.length) {
    models = normalizeModelList(rows.flatMap((r) => r.models || []));
  }
  const totalCost = rows.reduce((acc, r) => acc + (isNum(r.estimatedCost) ? r.estimatedCost : 0), 0);
  const totalTokens = rows.reduce((acc, r) => acc + (r.tokens || 0), 0);
  const totalRequests = rows.reduce((acc, r) => acc + (r.requests || 0), 0);
  return { rows, models, totalCost, totalTokens, totalRequests };
}

/** Upgraded Group Drill-Down Modal: summary + model breakdown bars + member-by-member usage & models. */
function openGroupMembersModal(ctx, g, ccy, statusUsers = []) {
  const { rows, models, totalCost, totalTokens, totalRequests } = resolveGroupDrilldown(g, statusUsers);
  const sub = isNum(g.priority)
    ? t('Priority #{p} \u00b7 {n} members', { p: fmt.int(g.priority), n: fmt.int(rows.length) })
    : `${t('Inherited from GCP Console')} \u00b7 ${t('{n} members', { n: fmt.int(rows.length) })}`;

  const summaryStrip = h('div', { class: 'ag-drill-summary' },
    h('div', { class: 'ag-drill-stat' },
      h('span', { class: 'ag-drill-stat-label' }, t('Members')),
      h('span', { class: 'ag-drill-stat-val' }, fmt.int(rows.length))),
    h('div', { class: 'ag-drill-stat' },
      h('span', { class: 'ag-drill-stat-label' }, t('Estimated cost')),
      h('span', { class: 'ag-drill-stat-val' }, money(totalCost, ccy)), meteringLine(sumMetering(rows))),
    h('div', { class: 'ag-drill-stat' },
      h('span', { class: 'ag-drill-stat-label' }, t('Tokens')),
      h('span', { class: 'ag-drill-stat-val' }, fmt.compact(totalTokens)),
      totalRequests > 0 ? h('span', { class: 'ag-drill-stat-sub' }, t('{n} requests', { n: fmt.int(totalRequests) })) : null),
    h('div', { class: 'ag-drill-stat' },
      h('span', { class: 'ag-drill-stat-label' }, t('Active models')),
      h('span', { class: 'ag-drill-stat-val' }, fmt.int(models.length))));

  const modelsSection = h('section', { class: 'ag-drill-sec' },
    h('div', { class: 'ag-drill-sec-head' },
      h('span', { class: 'ag-drill-sec-title' }, icon('cpu', { size: 14 }), t('Usage by model')),
      models.length ? h('span', { class: 'cell-sub' }, t('{n} models', { n: fmt.int(models.length) })) : null),
    drillModelBarsList(models, ccy, {
      emptyTitle: t('No model usage recorded for this group yet'),
    }));

  const membersTable = rows.length ? dataTable({
    columns: [
      { key: 'email', label: t('User'), render: (r) => identityCell(r, null, { compact: true }), value: (r) => r.email || '' },
      {
        key: 'models', label: t('Models & cost'), sortable: false,
        render: (r) => (r.models && r.models.length ? modelCostCell(r.models, ccy) : h('span', { class: 'text-muted' }, DASH)),
        csv: (r) => (r.models || []).map((x) => `${x.model}:${isNum(x.cost) ? x.cost : x.tokens}`).join('|'),
      },
      {
        key: 'tokens', label: t('Tokens'), align: 'num',
        render: (r) => (r.tokens > 0
          ? h('div', { class: 'cell-stack' },
            h('span', { class: 'fw-600 tabular' }, fmt.compact(r.tokens)),
            r.requests > 0 ? h('span', { class: 'cell-sub' }, t('{n} requests', { n: fmt.int(r.requests) })) : null)
          : h('span', { class: 'text-muted' }, DASH)),
        value: (r) => r.tokens || 0,
      },
      {
        key: 'estimatedCost', label: t('Estimated cost'), align: 'num',
        render: (r) => withMetering(isNum(r.estimatedCost) ? h('span', { class: 'fw-600 tabular' }, money(r.estimatedCost, ccy)) : h('span', { class: 'text-muted' }, DASH), r),
        value: (r) => (isNum(r.estimatedCost) ? r.estimatedCost : -1),
      },
      ...meteringColumns(rows, { exportOnly: true }),
      {
        key: 'utilizationPct', label: t('Cap usage'), align: 'num',
        render: (r) => (isNum(r.utilizationPct) ? capUsageCell(r.utilizationPct / 100) : h('span', { class: 'text-muted' }, DASH)),
        value: (r) => (isNum(r.utilizationPct) ? r.utilizationPct : -1),
      },
      {
        key: 'effectiveSource', label: t('Effective policy'), sortable: false,
        render: (r) => policySourceBadges(r, { showDefault: true }) || h('span', { class: 'cell-sub' }, ruleSourceLabel(r.ruleSource)),
      },
      { key: 'status', label: t('Status'), render: (r) => (r.status ? statusBadge(r.status, { size: 'sm' }) : h('span', { class: 'text-muted' }, DASH)), value: (r) => r.status || '' },
    ],
    rows,
    searchable: rows.length > 6,
    pageSize: 10,
    exportName: `antigravity-group-${g.id || 'members'}`,
    initialSort: { key: 'estimatedCost', dir: 'desc' },
    onRowClick: (r) => {
      if (!r.uid) return;
      m.close();
      openUserDrawer(r.uid, { email: r.email, onChanged: () => ctx.rerender() });
    },
  }) : emptyState({ icon: 'users', compact: true, title: t('No member details available') });

  const membersSection = h('section', { class: 'ag-drill-sec' },
    h('div', { class: 'ag-drill-sec-head' },
      h('span', { class: 'ag-drill-sec-title' }, icon('users', { size: 14 }), t('Member usage & models')),
      h('span', { class: 'cell-sub' }, t('{n} members', { n: fmt.int(rows.length) }))),
    membersTable);

  const m = openModal({
    title: t('Group details: {name}', { name: g.name || g.id }),
    subtitle: sub,
    wide: true,
    body: (el) => append(el, [summaryStrip, modelsSection, membersSection]),
    footer: (el) => append(el, [button({ label: t('Close'), variant: 'primary', onClick: () => m.close() })]),
  });
}

/** One-click picker wired to GET /api/v1/governance/antigravity/iam-groups for importing Cloud Identity & GCP IAM groups. */
function openImportIamGroupModal(ctx, s, { policy, onImported }) {
  const host = h('div', { class: 'stack' }, skeleton('lines'));
  let search = '';
  let fetched = null;
  const searchIn = textInput({
    value: '',
    placeholder: t('Filter discovered IAM / Cloud Identity groups by name, email or role...'),
    attrs: { 'aria-label': t('Filter IAM groups') },
    onInput: (v) => { search = String(v || '').trim().toLowerCase(); renderList(); },
  });
  const listHost = h('div', { class: 'iam-group-picker-list' });
  const headerSlot = h('div', { class: 'stack-sm' });

  const renderList = () => {
    if (!fetched) return;
    const all = Array.isArray(fetched.groups) ? fetched.groups : [];
    const filtered = search
      ? all.filter((g) => String(g.email || '').toLowerCase().includes(search)
        || String(g.displayName || '').toLowerCase().includes(search)
        || (g.roles || []).some((r) => String(r).toLowerCase().includes(search))
        || (g.projects || []).some((p) => String(p).toLowerCase().includes(search)))
      : all;
    if (!filtered.length) {
      const saHint = fetched.capsServiceAccount
        ? t('Add {sa} as a member of your GCP IAM / Cloud Identity group (IAM & Admin \u2192 Groups), or bind group:<email> in a project IAM policy, so it appears automatically.', { sa: fetched.capsServiceAccount })
        : t('No Cloud Identity groups or project IAM group:<email> bindings were discovered across readable workspace projects.');
      mount(listHost, emptyState({
        icon: 'users', compact: true,
        title: all.length ? t('No IAM groups match your filter') : t('No GCP IAM / Cloud Identity groups discovered'),
        body: all.length ? t('Try a different name, email, project, or role keyword.') : saHint,
      }));
      return;
    }
    mount(listHost, filtered.map((g) => {
      const projs = Array.isArray(g.projects) ? g.projects : [];
      const roles = Array.isArray(g.roles) ? g.roles : [];
      const sources = Array.isArray(g.sources) ? g.sources : [];
      const members = Array.isArray(g.members) ? g.members : [];
      const shortRole = (r) => String(r || '').replace(/^roles\//, '');
      const metaChips = [];
      if (sources.includes('cloud_identity')) {
        metaChips.push(badge(t('Cloud Identity'), 'info', { size: 'sm' }));
      }
      if (isNum(g.memberCount)) {
        const memTip = members.length ? members.slice(0, 10).join(', ') + (g.memberCount > members.length ? ` (+${g.memberCount - members.length})` : '') : null;
        metaChips.push(h('span', { class: ['quota-pill', 'waived'], 'data-tip': memTip }, t('{n} members', { n: fmt.int(g.memberCount) })));
      }
      if (projs.length) {
        metaChips.push(h('span', { class: ['quota-pill', 'regular'], 'data-tip': projs.join(', ') }, t('{n} projects', { n: fmt.int(projs.length) })));
      }
      roles.slice(0, 2).forEach((r) => metaChips.push(h('span', { class: 'budget-meta-pill', 'data-tip': r }, shortRole(r))));
      if (roles.length > 2) {
        metaChips.push(h('span', { class: 'budget-meta-pill', 'data-tip': roles.join(', ') }, `+${roles.length - 2}`));
      }
      const actBtn = g.alreadyManaged
        ? badge(t('Already managed'), 'success', { size: 'sm', dot: true })
        : button({
          label: t('Import'),
          icon: 'plus',
          size: 'sm',
          variant: 'primary',
          onClick: () => {
            m.close();
            const fallbackName = String(g.email || '').split('@')[0].replace(/[._-]+/g, ' ').replace(/\b\w/g, (ch) => ch.toUpperCase());
            const display = g.displayName && g.displayName !== g.email ? g.displayName : fallbackName;
            openGroupModal(ctx, s, {
              existing: null,
              prefill: { name: display || g.email, id: slugifyGroupId(g.email), googleGroup: g.email, priority: 50 },
              policy,
              iamGroups: all.map((x) => x.email).filter(Boolean),
              onSaved: onImported,
            });
          },
        });
      const showDisplay = g.displayName && g.displayName !== g.email;
      return h('div', { class: 'iam-group-picker-row' },
        h('div', { class: 'iam-group-picker-main' },
          h('div', { class: 'row wrap' },
            showDisplay ? h('span', { class: 'fw-600' }, g.displayName) : null,
            h('span', { class: showDisplay ? 'cell-mono cell-sub' : 'cell-mono fw-600' }, g.email || DASH)),
          h('div', { class: 'iam-group-picker-meta' }, ...metaChips)),
        actBtn);
    }));
  };

  const m = openModal({
    title: t('Import IAM Group'),
    subtitle: t('Select a discovered Cloud Identity / GCP IAM group to create a priority cap group (raised or lowered vs. default).'),
    wide: true,
    body: (el) => append(el, [host]),
    footer: (el) => append(el, [button({ label: t('Close'), onClick: () => m.close() })]),
  });

  api.get('/api/v1/governance/antigravity/iam-groups', null, { signal: ctx.signal }).then((res) => {
    fetched = res.data || {};
    const scanned = fmt.int(fetched.scannedProjects || 0);
    const total = fmt.int(fetched.totalProjects || 0);
    const unreadable = Array.isArray(fetched.unreadableProjects) ? fetched.unreadableProjects : [];
    const summaryLine = fetched.cloudIdentityChecked
      ? t('Checked Cloud Identity Groups and {scanned} of {total} workspace project IAM policies.', { scanned, total })
      : t('Scanned {scanned} of {total} workspace projects for IAM group bindings.', { scanned, total });
    mount(headerSlot,
      h('div', { class: 'row between wrap' },
        h('span', { class: 'cell-sub' }, summaryLine),
        badge(t('{n} discovered', { n: fmt.int((fetched.groups || []).length) }), 'info', { size: 'sm' })),
      unreadable.length ? banner({
        tone: 'warning',
        title: t('{n} project IAM policies could not be read', { n: fmt.int(unreadable.length) }),
        text: unreadable.join(', '),
      }) : null,
      searchIn);
    mount(host, headerSlot, listHost);
    renderList();
  }).catch((err) => {
    if (isAbort(err)) return;
    mount(host, errorState(err, { compact: true }));
  });
}

function aggregateInheritedUsage(group, statusUsers) {
  const members = new Set((group && group.effectiveMembers || []).map((m) => String(m || '').toLowerCase()).filter(Boolean));
  if (!members.size || !Array.isArray(statusUsers) || !statusUsers.length) return null;
  let requests = 0;
  let tokens = 0;
  let cost = 0;
  let hasCost = false;
  let incReqs = 0;
  let incTok = 0;
  let incList = 0;
  let incBilled = 0;
  let incWaived = 0;
  let ovReqs = 0;
  let ovTok = 0;
  let ovCost = 0;
  let hasQb = false;
  let excludeInc = false;
  let matched = 0;
  statusUsers.forEach((u) => {
    const em = String((u && u.email) || '').toLowerCase();
    if (!members.has(em)) return;
    matched += 1;
    requests += Number(u.requests || 0);
    tokens += Number(u.tokens || 0);
    if (isNum(u.estimatedCost)) { cost += u.estimatedCost; hasCost = true; }
    const q = extractQuota(u);
    if (q && q.hasIncluded) {
      hasQb = true;
      if (q.excludeIncludedQuota) excludeInc = true;
      incReqs += Number(q.includedRequests || 0);
      incTok += Number(q.includedTokens || 0);
      if (isNum(q.includedListValue)) incList += q.includedListValue;
      if (isNum(q.includedBilledCost)) incBilled += q.includedBilledCost;
      if (isNum(q.includedWaivedCost)) incWaived += q.includedWaivedCost;
      ovReqs += Number(q.overageRequests || 0);
      ovTok += Number(q.overageTokens || 0);
      if (isNum(q.overageCost)) ovCost += q.overageCost;
    }
  });
  if (!matched || (requests === 0 && tokens === 0 && !hasCost)) return null;
  const qb = hasQb ? {
    mode: excludeInc ? 'overage_only' : 'bill_all',
    excludeIncludedQuota: excludeInc,
    includedRequests: incReqs,
    includedTokens: incTok,
    includedListValue: incList,
    includedBilledCost: incBilled,
    includedWaivedCost: incWaived,
    overageRequests: ovReqs,
    overageTokens: ovTok,
    overageCost: ovCost,
    totalBilledCost: hasCost ? cost : null,
  } : null;
  return { requests, tokens, estimatedCost: hasCost ? cost : null, quotaBreakdown: qb };
}

function groupsSection(ctx, s) {
  const admin = isAdmin();
  const host = h('div', { class: 'stack-lg' }, skeleton('table'));
  let latestData = null;

  const nextSignal = createScopedReloadSignal(ctx.signal);
  const refresh = () => {
    const signal = nextSignal();
    return load(host, () => api.get('/api/v1/governance/antigravity/groups', null, { signal }), (res) => {
    const d = res.data || {};
    latestData = d;
    const groups = Array.isArray(d.groups) ? d.groups : [];
    const pol = d.policy || s.policy || {};
    const allMembers = [...((s && s.users) || []), ...((s && s.serviceAccounts) || [])];
    const ccy = pol.currency || ccyOf(s.policy || {});
    const summary = d.summary || {};
    const iamGroups = Array.isArray(d.iamGroups) ? d.iamGroups : (s.iamGroups || []);
    const notice = warningsNotice(res.meta && res.meta.warnings);
    const defaultCapLabel = pol.costCap ? fmt.currency(pol.costCap, ccy) : t('no cost cap');

    const modeBadge = d.mode === 'local_fanout'
      ? badge(t('Local control-plane grouping'), 'info', { size: 'sm', title: t('Connected Caps API does not expose /v1/groups; group caps are fanned out to per-user rules automatically.') })
      : badge(t('Caps API native groups'), 'success', { dot: true, size: 'sm', title: t('Groups and priority caps are evaluated natively by the Caps API across all managed projects.') });

    const precedenceStrip = h('div', { class: 'agy-precedence-bar' },
      h('div', { class: 'agy-precedence-steps' },
        h('span', { class: 'agy-prec-label' }, t('Cap resolution order')),
        h('span', { class: ['agy-prec-step', 'user'] }, t('1. User exception')),
        h('span', { class: 'agy-prec-arrow', 'aria-hidden': 'true' }, '\u203a'),
        h('span', { class: ['agy-prec-step', 'group'] }, pol.groupResolution === 'strictest' ? t('2. Group cap (lowest cap of all groups)') : t('2. Group cap (lowest priority # wins)')),
        h('span', { class: 'agy-prec-arrow', 'aria-hidden': 'true' }, '\u203a'),
        h('span', { class: ['agy-prec-step', 'policy'] }, t('3. Global default policy'))),
      modeBadge);

    const kpiStrip = h('div', { class: 'stat-row' },
      h('div', { class: 'stat' }, h('span', { class: 'stat-label' }, t('Groups')), h('span', { class: 'stat-value' }, fmt.int(isNum(summary.total) ? summary.total : groups.length))),
      h('div', { class: 'stat' }, h('span', { class: 'stat-label' }, t('With cap rules')), h('span', { class: 'stat-value' }, fmt.int(summary.withCaps || 0))),
      h('div', { class: 'stat' }, h('span', { class: 'stat-label' }, t('Shared pools')), h('span', { class: 'stat-value' }, fmt.int(summary.sharedPools || 0))),
      h('div', { class: 'stat' }, h('span', { class: 'stat-label' }, t('Members covered')), h('span', { class: 'stat-value' }, fmt.int(summary.membersCovered || 0))),
      h('div', { class: 'stat' }, h('span', { class: 'stat-label' }, t('Blocked groups')), h('span', { class: 'stat-value' }, fmt.int(summary.blocked || 0))));

    const createBtn = button({
      label: t('Custom group'),
      icon: 'plus',
      size: 'sm',
      variant: 'ghost',
      title: t('Create a manual override group outside GCP IAM Groups'),
      onClick: () => {
        if (!requireAdmin(t('Create group'))) return;
        openGroupModal(ctx, s, {
          existing: null,
          policy: pol,
          iamGroups,
          onSaved: () => { refresh(); ctx.rerender(); },
        });
      },
    });
    const refreshBtn = button({ icon: 'refresh', size: 'sm', title: t('Refresh'), onClick: () => refresh() });

    let tableNode;
    if (!groups.length) {
      const saHint = d.capsServiceAccount
        ? t('Groups created in Google Cloud Console (IAM & Admin \u2192 Groups) are inherited automatically. Add {sa} as a member of a GCP IAM group (or bind group:<email> in project IAM) so it appears here.', { sa: d.capsServiceAccount })
        : t('Groups created in Google Cloud Console (IAM & Admin \u2192 Groups) are inherited automatically once visible to the Caps API service account.');
      tableNode = emptyState({
        icon: 'users',
        compact: true,
        title: t('No GCP IAM groups inherited yet'),
        body: saHint,
        action: admin ? h('div', { class: 'row wrap' }, refreshBtn, createBtn) : null,
      });
    } else {
      tableNode = dataTable({
        columns: [
          {
            key: 'priority', label: t('Priority'), width: '104px',
            render: (g) => (isNum(g.priority) ? priorityBadge(g.priority) : badge(t('Default'), 'neutral', { size: 'sm', title: t('Follows global default policy until a custom group cap is set.') })),
            value: (g) => (isNum(g.priority) ? g.priority : 1e9),
            csv: (g) => (isNum(g.priority) ? g.priority : 'default'),
          },
          {
            key: 'name', label: t('Group'),
            render: (g) => {
              const isInherited = Boolean(g.inherited || g.googleGroup);
              const srcs = Array.isArray(g.discoverySources) ? g.discoverySources : [];
              const sourceChip = srcs.includes('cloud_identity')
                ? badge(t('Cloud Identity'), 'info', { size: 'sm' })
                : (srcs.includes('iam_binding') ? badge(t('IAM binding'), 'info', { size: 'sm' }) : null);
              return h('div', { class: 'cell-stack' },
                h('div', { class: 'row wrap' },
                  h('span', { class: 'fw-600' }, g.name || g.id),
                  !isInherited ? h('span', { class: 'cell-mono cell-sub' }, g.id) : null,
                  sourceChip),
                g.description ? h('span', { class: 'cell-sub' }, g.description) : null,
                g.googleGroup ? h('div', { class: 'row wrap' },
                  h('span', { class: 'cell-mono cell-sub' }, g.googleGroup),
                  g.syncedAt ? h('span', { class: 'cell-sub' }, t('Synced {when}', { when: fmt.relative(g.syncedAt) }))
                    : (g.inherited && !g.managed ? h('span', { class: 'cell-sub' }, t('Inherited from GCP Console')) : null),
                  g.syncError ? badge(t('Sync warning'), 'warning', { size: 'sm', title: g.syncError }) : null) : null);
            },
            value: (g) => `${g.name || ''} ${g.id || ''} ${g.googleGroup || ''}`,
            csv: (g) => `${g.name || g.id}${g.googleGroup ? ` (${g.googleGroup})` : ''}`,
          },
          {
            key: 'memberCount', label: t('Members'), align: 'num',
            render: (g) => {
              const isInherited = Boolean(g.inherited || g.googleGroup);
              const parts = [];
              if (isInherited) {
                parts.push(t('Inherited from GCP'));
                if ((g.excluded || []).length) parts.push(t('{n} excluded', { n: fmt.int(g.excluded.length) }));
              } else {
                if ((g.members || []).length) parts.push(t('{n} manual', { n: fmt.int(g.members.length) }));
                if ((g.syncedMembers || []).length) parts.push(t('{n} synced', { n: fmt.int(g.syncedMembers.length) }));
                if ((g.excluded || []).length) parts.push(t('{n} excluded', { n: fmt.int(g.excluded.length) }));
              }
              const tip = (g.effectiveMembers || []).slice(0, 12).join(', ') + ((g.effectiveMembers || []).length > 12 ? ` (+${g.effectiveMembers.length - 12})` : '');
              return h('div', { class: 'cell-stack', 'data-tip': tip || null, style: 'align-items:flex-end' },
                h('div', { class: 'row' },
                  h('span', { class: 'fw-600 tabular' }, fmt.int(g.memberCount || 0)),
                  button({
                    label: t('View details'),
                    size: 'sm',
                    variant: 'ghost',
                    onClick: (ev) => { ev.stopPropagation(); openGroupMembersModal(ctx, g, ccy, allMembers); },
                  })),
                parts.length ? h('span', { class: 'cell-sub' }, parts.join(' \u00b7 ')) : null);
            },
            value: (g) => g.memberCount || 0,
            csv: (g) => (g.effectiveMembers || []).join('|'),
          },
          {
            key: 'capRule', label: t('Cap rule & vs. default'), sortable: false,
            render: (g) => (g.capRule || g.blocked
              ? groupRuleCell(g, ccy)
              : h('div', { class: 'cell-stack' },
                h('span', { class: 'text-muted' }, t('Inherits default policy')),
                pol.costCap ? h('span', { class: 'cell-sub' }, defaultCapLabel) : null)),
            csv: (g) => (g.capRule ? `${g.capRule.type}:${g.capRule.pool || 'per_member'}:${g.capRule.costCap ?? ''}` : 'default'),
          },
          {
            key: 'usage', label: t('Usage & status'), align: 'num',
            render: (g) => {
              const u = g.usage || aggregateInheritedUsage(g, allMembers);
              const util = isNum(g.utilizationPct) ? g.utilizationPct / 100.0 : null;
              const statusTags = [];
              if (g.blocked) statusTags.push(badge(t('Blocked'), 'danger', { dot: true, size: 'sm' }));
              else if (g.overCap) statusTags.push(badge(t('Over cap'), 'warning', { dot: true, size: 'sm' }));
              const grpQuotaSrc = { ...(u || {}), quotaBreakdown: g.quotaBreakdown || (u && u.quotaBreakdown) || null, costBasis: g.costBasis || (u && u.costBasis) || null };
              const gq = extractQuota(grpQuotaSrc);
              const costNode = gq && gq.hasSplit
                ? quotaCostCell(grpQuotaSrc, ccy, { showSub: true, costField: 'estimatedCost' })
                : (u ? h('span', { class: 'fw-600 tabular' }, isNum(u.estimatedCost) ? money(u.estimatedCost, ccy) : fmt.compact(u.tokens)) : h('span', { class: 'text-muted' }, DASH));
              return h('div', { class: 'cell-stack', style: 'align-items:flex-end' },
                statusTags.length ? h('div', { class: 'row wrap' }, ...statusTags) : null,
                costNode,
                u ? h('span', { class: 'cell-sub' }, t('{tok} tokens \u00b7 {reqs} requests', { tok: fmt.compact(u.tokens), reqs: fmt.int(u.requests) })) : null,
                meteringLine(g),
                isNum(util) ? capUsageCell(util) : null);
            },
            value: (g) => {
              const u = g.usage || aggregateInheritedUsage(g, allMembers);
              return (u && isNum(u.estimatedCost) ? u.estimatedCost : 0);
            },
          },
          {
            key: 'actions', label: '', actions: true, csv: false,
            render: (g) => {
              const isUnmanagedInherited = Boolean(g.inherited && g.managed === false);
              if (isUnmanagedInherited) {
                return h('div', { class: 'row nowrap' },
                  button({
                    label: t('Set cap'),
                    icon: 'sliders',
                    size: 'sm',
                    variant: 'primary',
                    onClick: () => {
                      if (!requireAdmin(t('Edit group'))) return;
                      openGroupModal(ctx, s, {
                        existing: g,
                        policy: pol,
                        iamGroups,
                        onSaved: () => { refresh(); ctx.rerender(); },
                      });
                    },
                  }),
                  button({
                    icon: 'lock',
                    size: 'sm',
                    variant: 'danger',
                    title: t('Block all members of group'),
                    onClick: () => toggleGroupBlock(ctx, g, () => { refresh(); ctx.rerender(); }),
                  }));
              }
              return h('div', { class: 'row nowrap' },
                button({
                  icon: 'edit', size: 'sm', title: t('Edit group & cap rule'),
                  onClick: () => {
                    if (!requireAdmin(t('Edit group'))) return;
                    openGroupModal(ctx, s, {
                      existing: g,
                      policy: pol,
                      iamGroups,
                      onSaved: () => { refresh(); ctx.rerender(); },
                    });
                  },
                }),
                g.googleGroup && d.mode !== 'local_fanout' ? button({
                  icon: 'refresh', size: 'sm', title: t('Sync Google Group members now'),
                  onClick: async () => {
                    if (!requireAdmin(t('Sync Google Group'))) return;
                    try {
                      const sr = await postConfirmed('/api/v1/governance/antigravity/groups/sync', { id: g.id });
                      if (!sr) return;
                      const sd = sr.data || {};
                      toast({
                        title: sd.synced ? t('Google Group synced') : t('Sync completed with notice'),
                        text: sd.error ? serverText(sd.error) : t('{name}: {n} synced members.', { name: g.name, n: fmt.int(sd.members || 0) }),
                        tone: sd.error ? 'warning' : 'success',
                      });
                      refresh();
                    } catch (err) {
                      toast(writeErrorToast(err, t('Sync failed')));
                    }
                  },
                }) : null,
                button({
                  icon: g.blocked ? 'unlock' : 'lock',
                  size: 'sm',
                  variant: g.blocked ? 'primary' : 'danger',
                  title: g.blocked ? t('Unblock group') : t('Block all members of group'),
                  onClick: () => toggleGroupBlock(ctx, g, () => { refresh(); ctx.rerender(); }),
                }),
                button({
                  icon: 'trash', size: 'sm',
                  title: g.inherited ? t('Reset to global default policy') : t('Delete group'),
                  onClick: () => deleteGroupAction(ctx, g, () => { refresh(); ctx.rerender(); }),
                }));
            },
          },
        ],
        rows: groups,
        pageSize: 12,
        searchable: groups.length > 6,
        exportName: 'antigravity-groups',
        initialSort: { key: 'priority', dir: 'asc' },
        onRowClick: (g) => openGroupMembersModal(ctx, g, ccy, allMembers),
      });
    }

    const grpCard = card({
      title: t('Priority groups & cap overrides'),
      subtitle: t('GCP IAM / Cloud Identity groups are inherited automatically with their console members. Assign priority tiers to raise or lower caps vs. default ({cap}).', {
        cap: defaultCapLabel,
      }),
      actions: h('div', { class: 'row wrap' }, refreshBtn, admin ? createBtn : null),
      flush: true,
      body: h('div', null,
        notice ? h('div', { class: 'card-body flush-top' }, notice) : null,
        h('div', { class: 'card-body stack' }, precedenceStrip, kpiStrip),
        tableNode),
    });
    mount(host, grpCard);
  }, { skeletonKind: 'table', signal });
  };

  refresh();
  return host;
}

async function toggleGroupBlock(ctx, group, onDone) {
  const unblock = Boolean(group.blocked);
  if (!requireAdmin(unblock ? t('Unblock group') : t('Block group'))) return;
  const ok = await confirmDialog({
    title: unblock ? t('Unblock group {name}', { name: group.name }) : t('Block group {name}', { name: group.name }),
    message: unblock
      ? t('Removes the group-level block for {name} ({n} effective members). Individual user rules still apply.', { name: group.name, n: fmt.int(group.memberCount || 0) })
      : t('Immediately denies the services of the cap policy to all {n} effective members of {name} until unblocked. Service accounts in the group are only alerted.', { n: fmt.int(group.memberCount || 0), name: group.name }),
    confirmLabel: unblock ? t('Unblock group') : t('Block group'),
    tone: unblock ? 'primary' : 'danger',
    requireText: unblock ? null : 'BLOCK',
  });
  if (!ok) return;
  try {
    let res;
    if (!unblock && group.inherited && group.managed === false) {
      res = await postConfirmed('/api/v1/governance/antigravity/groups', {
        update: false,
        id: group.id,
        name: group.name || group.id,
        priority: 50,
        googleGroup: group.googleGroup,
        members: [],
        capRule: { type: 'block', note: 'Blocked via console' },
      });
    } else {
      // Giving access back never waits for a question.
      res = unblock ? await postAction('/api/v1/governance/antigravity/groups/action', { id: group.id, action: 'unblock' })
        : await postConfirmed('/api/v1/governance/antigravity/groups/action', { id: group.id, action: 'block' });
    }
    if (!res) return;
    const still = (res.data && res.data.stillBlocked) || [];
    const checked = !res.data || res.data.stillBlockedChecked !== false;
    const waiting = still.length > 0 && still.every((u) => u.source === 'unblock_pending');
    if (unblock && (still.length || !checked)) {
      const stillTitle = !still.length
        ? t('Members may still be blocked')
        : (waiting
          ? (still.length === 1 ? t('1 member gets access back at the next run') : t('{n} members get access back at the next run', { n: fmt.int(still.length) }))
          : (still.length === 1 ? t('1 member is still blocked') : t('{n} members are still blocked', { n: fmt.int(still.length) })));
      openModal({
        title: stillTitle,
        subtitle: waiting ? t('The group block is lifted. The denial is still in place until the next enforcement run removes it.') : t('The group block is lifted. The table shows what still applies to each member.'),
        body: (el) => append(el, [checked ? null : banner({ tone: 'warning', text: t('The current state could not be read, so members may be missing from this list.') }), dataTable({
          columns: [
            { key: 'email', label: t('User'), render: (u) => identityCell(u, null, { compact: true }), value: (u) => u.email },
            { key: 'source', label: t('Blocked by'), render: (u) => stillBlockedBy(u.source), value: (u) => u.source || '' },
            { key: 'when', label: t('When'), render: (u) => (u.when === 'next_run' ? t('At the next run') : t('Now')), value: (u) => u.when },
          ],
          rows: still, pageSize: 10, searchable: still.length > 8, onRowClick: (u) => u && u.uid && openUserDrawer(u.uid, { email: u.email, onChanged: onDone }),
        })]),
        footer: (el, dialog) => append(el, [button({ label: t('Close'), variant: 'primary', onClick: () => dialog.close() })]),
      });
    }
    const recNote = reconciliationNote(res && res.data && res.data.reconciliation, res && res.data && res.data.run);
    toast({
      title: unblock ? t('Group unblocked') : t('Group blocked'),
      text: recNote ? `${group.name} \u00b7 ${recNote}` : group.name,
      tone: 'success',
      timeout: recNote ? 8000 : 4800,
    });
    if (onDone) onDone();
  } catch (err) {
    toast(writeErrorToast(err, t('Action refused')));
  }
}

/** What still denies a member after a group unblock, from the source the Caps API names. */
function stillBlockedBy(source) {
  const [, kind, gid] = /^(group|limit of group|shared pool of group):(.*)$/.exec(source || '') || [];
  if (kind === 'group') return t('Block of group {name}', { name: gid });
  if (kind === 'limit of group') return t('Cap of group {name}', { name: gid });
  if (kind === 'shared pool of group') return t('Shared pool of group {name}', { name: gid });
  if (source === 'user_block') return t('Own block');
  if (source === 'user_limit') return t('Own cap');
  if (source === 'default_limit') return t('Default cap');
  if (source === 'unblock_pending') return t('Unblock not applied yet');
  return t('Unknown');
}

async function deleteGroupAction(ctx, group, onDone) {
  if (!requireAdmin(t('Delete group'))) return;
  const isInherited = Boolean(group.inherited || group.googleGroup);
  const ok = await confirmDialog({
    title: isInherited
      ? t('Reset {name} to default policy', { name: group.name })
      : t('Delete group {name}', { name: group.name }),
    message: isInherited
      ? t('Removes the custom cap rule and priority override for {name}. The GCP IAM group itself is not deleted; its {n} member(s) will follow the next-priority group or the default policy.', {
        name: group.name, n: fmt.int(group.memberCount || 0),
      })
      : t('Deletes group {name} ({id}) and its group cap rule. Its {n} member(s) will fall back to their next-priority group or the default policy.', {
        name: group.name, id: group.id, n: fmt.int(group.memberCount || 0),
      }),
    confirmLabel: isInherited ? t('Reset to default') : t('Delete'),
    tone: 'danger',
  });
  if (!ok) return;
  try {
    const res = await postConfirmed('/api/v1/governance/antigravity/groups/delete', { id: group.id });
    if (!res) return;
    const recNote = reconciliationNote(res && res.data && res.data.reconciliation, res && res.data && res.data.run);
    toast({
      title: isInherited ? t('Group reset to default policy') : t('Group deleted'),
      text: recNote ? `${group.name} \u00b7 ${recNote}` : group.name,
      tone: 'success',
      timeout: recNote ? 8000 : 4800,
    });
    if (onDone) onDone();
  } catch (err) {
    toast(writeErrorToast(err, t('Delete failed')));
  }
}

async function openGroupModal(ctx, s, { existing = null, prefill = null, policy = null, iamGroups = [], onSaved = null } = {}) {
  const pol = policy || (s && s.policy) || {};
  const prioHelp = pol.groupResolution === 'strictest'
    ? t('The lowest cap of all groups applies now, so this number does not change which cap a person gets.')
    : t('Lower number = higher precedence over other groups.');
  const ccy = pol.currency || ccyOf(pol);
  const allUsers = [...(Array.isArray(s && s.users) ? s.users : []), ...(Array.isArray(s && s.serviceAccounts) ? s.serviceAccounts : [])];
  const isInheritedIam = Boolean((existing && (existing.inherited || existing.googleGroup)) || (prefill && prefill.googleGroup));
  const isUpdate = Boolean(existing && existing.managed !== false);
  const initRule = existing && existing.capRule ? existing.capRule : null;

  const state = {
    idTouched: isUpdate || isInheritedIam || Boolean(prefill && prefill.id),
    ruleMode: initRule ? (initRule.type || 'limit') : (prefill && prefill.ruleMode ? prefill.ruleMode : 'limit'),
    pool: (initRule && initRule.pool) || 'per_member',
    scope: (initRule && initRule.scope) || '',
    members: isInheritedIam ? new Set() : new Set([...(existing ? (existing.members || []) : []), ...(prefill && prefill.members ? prefill.members : [])]),
    excluded: new Set(existing ? (existing.excluded || []) : []),
    search: '',
  };

  const uid = `agy-grp-${Date.now()}`;
  const nameIn = textInput({
    value: existing ? (existing.name || '') : ((prefill && prefill.name) || ''),
    placeholder: t('e.g., Core AI Research, Power Users, Contractors'),
    attrs: { maxlength: 120, required: true, 'aria-label': t('Group name') },
  });
  const idIn = textInput({
    value: existing ? (existing.id || '') : ((prefill && prefill.id) || ''),
    placeholder: 'core-ai-research',
    attrs: { maxlength: 64, disabled: isUpdate ? true : null, pattern: '^[a-z0-9][a-z0-9._-]{0,63}$', 'aria-label': t('Group ID') },
  });
  nameIn.addEventListener('input', () => {
    nameIn.removeAttribute('aria-invalid');
    if (!state.idTouched && !isUpdate) idIn.value = slugifyGroupId(nameIn.value);
  });
  idIn.addEventListener('input', () => {
    state.idTouched = true;
    idIn.removeAttribute('aria-invalid');
  });

  const prioIn = textInput({
    value: String(existing && isNum(existing.priority) ? existing.priority : ((prefill && isNum(prefill.priority)) ? prefill.priority : 50)),
    type: 'number',
    attrs: { min: 0, max: 100000, step: 1, 'aria-label': t('Priority') },
  });
  prioIn.addEventListener('input', () => prioIn.removeAttribute('aria-invalid'));
  const prioPresets = h('div', { class: 'chips' }, [
    [10, t('10 · VIP / Executive')],
    [50, t('50 · Raised cap')],
    [100, t('100 · Standard')],
    [200, t('200 · Restricted')],
  ].map(([val, lbl]) => chip(lbl, { onClick: () => { prioIn.value = String(val); prioIn.removeAttribute('aria-invalid'); } })));

  const descIn = textInput({
    value: existing ? (existing.description || '') : '',
    placeholder: t('Optional description of who belongs in this group'),
    attrs: { maxlength: 500, 'aria-label': t('Description') },
  });

  const ggListId = `${uid}-iam-groups`;
  const ggIn = textInput({
    value: existing ? (existing.googleGroup || '') : ((prefill && prefill.googleGroup) || ''),
    placeholder: t('Optional, e.g., ai-power-users@example.com'),
    attrs: { list: ggListId, autocomplete: 'off', 'aria-label': t('Google Group email') },
  });
  ggIn.addEventListener('input', () => ggIn.removeAttribute('aria-invalid'));
  const ggDatalist = h('datalist', { id: ggListId }, (iamGroups || []).map((g) => h('option', { value: g })));

  /* ---- Eligible + Manual Member Picker ---- */
  const memberCountEl = h('span', { class: 'cell-sub' });
  const memberListEl = h('div', { class: 'agy-member-list', role: 'group', 'aria-label': t('Select group members') });
  const memberSearchIn = textInput({
    value: '',
    placeholder: t('Search eligible users by email or org unit...'),
    attrs: { 'aria-label': t('Search users') },
    onInput: (v) => { state.search = String(v || '').trim().toLowerCase(); renderMemberPicker(); },
  });
  const extraEmailsIn = textInput({
    value: '',
    placeholder: t('Add emails separated by commas or spaces'),
    attrs: { 'aria-label': t('Add additional emails') },
  });
  const addExtraBtn = button({
    label: t('Add'), size: 'sm',
    onClick: () => {
      const added = parseEmailList(extraEmailsIn.value).filter((e) => EMAIL_RE.test(e));
      if (!added.length) return;
      added.forEach((e) => { state.members.add(e); state.excluded.delete(e); });
      extraEmailsIn.value = '';
      renderMemberPicker();
      renderExcludedPicker();
    },
  });

  const orgUnits = Array.from(new Set(allUsers.map((u) => orgUnitName(u.orgUnit)).filter(Boolean))).sort();
  const orgPicker = orgUnits.length ? selectInput(
    [{ value: '', label: t('+ Add by Org Unit...') }, ...orgUnits.map((ou) => ({ value: ou, label: ou }))],
    '',
    (v) => {
      if (!v) return;
      allUsers.filter((u) => orgUnitName(u.orgUnit) === v && u.email).forEach((u) => {
        state.members.add(u.email.toLowerCase());
        state.excluded.delete(u.email.toLowerCase());
      });
      orgPicker.querySelector('select').value = '';
      renderMemberPicker();
      renderExcludedPicker();
    },
    { 'aria-label': t('Add by Org Unit') },
  ) : null;

  const syncedSet = new Set((existing && existing.syncedMembers) || []);
  const allCandidateEmails = () => {
    const map = new Map();
    allUsers.forEach((u) => { if (u.email) map.set(u.email.toLowerCase(), u); });
    [...state.members, ...syncedSet, ...state.excluded].forEach((e) => {
      if (e && !map.has(e)) map.set(e, { email: e, hasUsage: false });
    });
    return [...map.values()].sort((a, b) => a.email.localeCompare(b.email));
  };

  function renderMemberPicker() {
    const candidates = allCandidateEmails();
    const q = state.search;
    const shown = q
      ? candidates.filter((u) => u.email.includes(q) || orgUnitName(u.orgUnit).toLowerCase().includes(q))
      : candidates;
    const effCount = new Set([...state.members, ...syncedSet].filter((e) => !state.excluded.has(e))).size;
    memberCountEl.textContent = t('{manual} manual \u00b7 {synced} synced \u00b7 {eff} effective', {
      manual: fmt.int(state.members.size),
      synced: fmt.int(syncedSet.size),
      eff: fmt.int(effCount),
    });
    if (!shown.length) {
      mount(memberListEl, h('div', { class: 'agy-member-empty' }, t('No matching users. Paste emails below to add manually.')));
      return;
    }
    mount(memberListEl, shown.map((u) => {
      const em = u.email.toLowerCase();
      const isManual = state.members.has(em);
      const isSynced = syncedSet.has(em);
      const ouLabel = orgUnitName(u.orgUnit);
      const cb = h('input', {
        type: 'checkbox',
        class: 'agy-row-check',
        checked: isManual ? true : null,
        onchange: () => {
          if (cb.checked) { state.members.add(em); state.excluded.delete(em); }
          else state.members.delete(em);
          renderMemberPicker();
          renderExcludedPicker();
        },
      });
      return h('label', { class: ['agy-member-item', isManual ? 'checked' : ''] },
        cb,
        h('span', { class: 'agy-member-email' }, em),
        isAccount(u) ? h('span', { class: ['agy-user-tag', 'licensed'] }, t('Service account')) : null,
        u.hasUsage === false ? h('span', { class: ['agy-user-tag', 'unused'] }, t('Unused')) : null,
        isSynced ? h('span', { class: ['agy-user-tag', 'licensed'] }, t('Synced')) : null,
        ouLabel ? h('span', { class: 'cell-sub' }, ouLabel) : null);
    }));
  }

  const excludedListEl = h('div', { class: 'agy-member-list', role: 'group', 'aria-label': t('Excluded members') });
  function renderExcludedPicker() {
    const candidates = allCandidateEmails();
    mount(excludedListEl, candidates.length ? candidates.map((u) => {
      const em = u.email.toLowerCase();
      const isEx = state.excluded.has(em);
      const cb = h('input', {
        type: 'checkbox',
        class: 'agy-row-check',
        checked: isEx ? true : null,
        onchange: () => {
          if (cb.checked) state.excluded.add(em);
          else state.excluded.delete(em);
          renderMemberPicker();
        },
      });
      return h('label', { class: ['agy-member-item', isEx ? 'checked' : ''] },
        cb,
        h('span', { class: 'agy-member-email' }, em),
        syncedSet.has(em) ? h('span', { class: ['agy-user-tag', 'licensed'] }, t('Synced')) : null);
    }) : h('div', { class: 'agy-member-empty' }, t('No users to exclude.')));
  }

  const excludedDetails = h('details', { class: 'period-advanced', open: state.excluded.size > 0 ? true : null },
    h('summary', { class: 'period-advanced-summary' }, t('Exclusions ({n})', { n: fmt.int(state.excluded.size) })),
    h('div', { class: 'period-advanced-body stack-sm' },
      h('p', { class: 'muted' }, t('Excluded users are ignored by this group even if they belong to the linked Google Group.')),
      excludedListEl));

  /* ---- Inline Group Cap Rule Editor ---- */
  const costIn = textInput({
    value: initRule && isNum(initRule.costCap) ? String(initRule.costCap) : '',
    type: 'number',
    placeholder: pol.costCap ? t('Default: {v} (0 = unlimited)', { v: fmt.currency(pol.costCap, ccy) }) : t('Empty = inherit · 0 = unlimited'),
    attrs: { min: 0, step: 'any', 'aria-label': t('Group cost cap') },
  });
  const tokIn = textInput({
    value: initRule && isNum(initRule.tokenCap) ? String(initRule.tokenCap) : '',
    type: 'number',
    placeholder: pol.tokenCap ? t('Default: {v} (0 = unlimited)', { v: fmt.compact(pol.tokenCap) }) : t('Empty = inherit · 0 = unlimited'),
    attrs: { min: 0, step: 1000, 'aria-label': t('Group token cap') },
  });
  const reqIn = textInput({
    value: initRule && isNum(initRule.requestCap) ? String(initRule.requestCap) : '',
    type: 'number',
    placeholder: pol.requestCap ? t('Default: {v} (0 = unlimited)', { v: fmt.int(pol.requestCap) }) : t('Empty = inherit · 0 = unlimited'),
    attrs: { min: 0, step: 10, 'aria-label': t('Group request cap') },
  });
  const ruleNoteIn = textInput({
    value: (initRule && initRule.note) || '',
    placeholder: t('Reason or policy reference (optional)'),
    attrs: { maxlength: 200, 'aria-label': t('Rule note') },
  });
  const poolSel = selectInput([
    { value: 'per_member', label: t('Per member (each member gets this cap)') },
    { value: 'shared', label: t('Shared pool (all members share one cap)') },
  ], state.pool, (v) => { state.pool = v; }, { 'aria-label': t('Cap pool mode') });
  const scopeSel = selectInput([
    { value: '', label: t('Follow global policy ({scope})', { scope: capScopeLabel(pol.capScope) }) },
    { value: 'total', label: t('Total across all managed projects') },
    { value: 'per_project', label: t('Per project separately') },
  ], state.scope, (v) => { state.scope = v; }, { 'aria-label': t('Group project scope') });

  const cmpPreviewHost = h('div', { class: 'agy-cmp-preview', role: 'status', 'aria-live': 'polite' });
  const syncComparison = () => {
    const cVal = numberOrNull(costIn, false);
    const tVal = numberOrNull(tokIn, true);
    const rVal = numberOrNull(reqIn, true);
    const comp = computeClientComparison(
      Number.isNaN(cVal) ? null : cVal,
      Number.isNaN(tVal) ? null : tVal,
      Number.isNaN(rVal) ? null : rVal,
      pol,
    );
    const baseText = t('Global default: Cost {c} \u00b7 Tokens {t} \u00b7 Requests {r}', {
      c: pol.costCap ? fmt.currency(pol.costCap, ccy) : t('off'),
      t: pol.tokenCap ? fmt.compact(pol.tokenCap) : t('off'),
      r: pol.requestCap ? fmt.int(pol.requestCap) : t('off'),
    });
    mount(cmpPreviewHost, h('span', { class: 'cell-sub' }, baseText), formatComparisonBadge(comp));
  };
  [costIn, tokIn, reqIn].forEach((inp) => inp.addEventListener('input', () => { inp.removeAttribute('aria-invalid'); syncComparison(); }));

  const grpProjCapsEd = projectCapsEditor(initRule && initRule.projectCaps, ccy);
  const grpProjCapsDetails = h('details', {
    class: 'period-advanced',
    open: grpProjCapsEd.count() > 0 ? true : null,
  },
    h('summary', { class: 'period-advanced-summary' }, t('Per-project cap overrides (optional)')),
    h('div', { class: 'period-advanced-body' }, grpProjCapsEd.el));

  // Caps API 1.9.0: what reaching the cap does, and what the rule does to the service accounts in the group.
  const fine = Boolean((pol.features || (s && s.policy && s.policy.features) || (s && s.features) || {}).ruleActions);
  let onLimit = (initRule && initRule.onLimit) || '';
  let accountAction = (initRule && initRule.serviceAccountAction) || 'notify';
  const onLimitSel = selectInput([{ value: '', label: t('Follow the enforcement mode') }, ...Object.entries(ON_LIMIT_LABELS).map(([value, label]) => ({ value, label: t(label) }))], onLimit, (v) => { onLimit = v; }, { 'aria-label': t('When the cap is reached') });
  const accountActionSel = selectInput([
    { value: 'notify', label: t('Alert only (recommended)') },
    { value: 'skip', label: t('Leave them out of this rule') },
    { value: 'block', label: t('Treat them like people (can stop applications)') },
  ], accountAction, (v) => { accountAction = v; }, { 'aria-label': t('Service accounts in this group') });
  const accountActionField = field({ label: t('Service accounts in this group'), help: t('Only accounts whose impact you confirm are blocked. Accounts that join later are only alerted.'), control: accountActionSel });

  const limitFields = h('div', { class: 'stack' },
    cmpPreviewHost,
    fine ? field({ label: t('When the cap is reached'), control: onLimitSel }) : null,
    h('div', { class: 'cell-sub' }, t('Group caps reset on the cap policy schedule: {reset}', { reset: resetText(pol) })),
    h('div', { class: 'field-row' },
      field({ label: t('Pool mode'), control: poolSel }),
      field({ label: t('Multi-project scope'), control: scopeSel })),
    h('div', { class: 'field-row' },
      field({ label: t('Cost cap ({ccy})', { ccy }), help: t('Set higher to raise or lower to tighten vs. default; 0 = unlimited.'), control: costIn }),
      field({ label: t('Token cap'), help: t('Empty inherits default; 0 = unlimited.'), control: tokIn })),
    h('div', { class: 'field-row' },
      field({ label: t('Request cap'), help: t('Empty inherits default; 0 = unlimited.'), control: reqIn }),
      field({ label: t('Note'), control: ruleNoteIn })),
    grpProjCapsDetails);

  const blockProjectsIn = textInput({
    value: initRule && Array.isArray(initRule.projects) ? initRule.projects.join(', ') : '',
    mono: true,
    placeholder: t('Empty = all managed projects (e.g., proj-a, proj-b)'),
    attrs: { autocomplete: 'off', spellcheck: 'false', 'aria-label': t('Target projects') },
  });
  const blockProjectsField = field({
    label: t('Target projects (optional)'),
    help: t('Limit the block to specific GCP project IDs separated by commas. Leave empty to block all managed projects.'),
    control: blockProjectsIn,
  });
  const ruleNoteOnly = field({ label: t('Note'), control: textInput({ value: (initRule && initRule.note) || '', placeholder: t('Reason (optional)'), attrs: { maxlength: 200 } }) });
  // The stored service scope of the rule (set through the Caps API). The dialog has no editor for it, so it is shown
  // and kept as is on save (the BFF merges fields the dialog does not send; QA WS4-01).
  const initServices = (initRule && Array.isArray(initRule.services)) ? initRule.services.filter(Boolean) : [];
  const servicesNote = h('div', { class: 'cell-sub', 'data-testid': 'group-rule-services' },
    initServices.length
      ? t('Service scope: {services} (kept on save)', { services: initServices.map((sv) => (PROJECT_CAP_SERVICE_META[sv] && PROJECT_CAP_SERVICE_META[sv].label) || sv).join(', ') })
      : '');
  const ruleModeSel = selectInput([
    { value: 'none', label: t('No cap rule (grouping only — inherits default)') },
    { value: 'limit', label: t('Custom cap (raise or lower vs. default policy)') },
    { value: 'allow', label: t('Always allow (exempt members from caps)') },
    { value: 'block', label: t('Always block (deny members immediately)') },
  ], state.ruleMode, (v) => { state.ruleMode = v; syncRuleMode(); }, { 'aria-label': t('Group cap rule') });

  const syncRuleMode = () => {
    limitFields.hidden = state.ruleMode !== 'limit';
    ruleNoteOnly.hidden = !(state.ruleMode === 'allow' || state.ruleMode === 'block');
    blockProjectsField.hidden = state.ruleMode !== 'block';
    servicesNote.hidden = state.ruleMode === 'none' || !initServices.length;
    accountActionField.hidden = !fine || (state.ruleMode !== 'limit' && state.ruleMode !== 'block');
    if (state.ruleMode === 'limit') syncComparison();
  };

  renderMemberPicker();
  renderExcludedPicker();
  syncRuleMode();

  const err = h('div', { class: 'field-error', role: 'alert' });
  const saveBtn = button({
    label: isInheritedIam ? t('Save group cap') : (isUpdate ? t('Save group') : t('Create group')),
    variant: 'primary',
  });

  const inheritedMembers = (existing && Array.isArray(existing.effectiveMembers) && existing.effectiveMembers.length)
    ? existing.effectiveMembers
    : ((existing && Array.isArray(existing.syncedMembers)) ? existing.syncedMembers : []);
  const inheritedCard = isInheritedIam ? h('div', { class: 'iam-inherited-card' },
    h('div', { class: 'row between wrap' },
      h('div', { class: 'row wrap' },
        h('span', { class: 'fw-600' }, (existing && existing.name) || (prefill && prefill.name) || ggIn.value),
        h('span', { class: 'cell-mono cell-sub' }, (existing && existing.googleGroup) || (prefill && prefill.googleGroup) || ''),
        badge(t('Cloud Identity'), 'info', { size: 'sm' })),
      badge(t('{n} members', { n: fmt.int((existing && isNum(existing.memberCount)) ? existing.memberCount : inheritedMembers.length) }), 'success', { size: 'sm', dot: true })),
    h('p', { class: 'cell-sub' }, t('Membership is inherited and synced automatically from Google Cloud Console (IAM & Admin \u2192 Groups). Manage members in GCP Console.')),
    inheritedMembers.length ? h('div', { class: 'chips' }, [
      ...inheritedMembers.slice(0, 8).map((em) => h('span', { class: 'budget-meta-pill' }, em)),
      inheritedMembers.length > 8 ? h('span', { class: 'budget-meta-pill' }, `+${inheritedMembers.length - 8}`) : null,
    ].filter(Boolean)) : null) : null;

  const modalBodyNodes = isInheritedIam ? [
    inheritedCard,
    field({ label: t('Priority (0–100,000)'), help: prioHelp, control: h('div', { class: 'stack-sm' }, prioIn, prioPresets) }),
    h('fieldset', { class: 'period-fieldset' },
      h('legend', { class: 'field-label' }, t('Group cap policy')),
      h('div', { class: 'stack' },
        field({ label: t('Policy action'), control: ruleModeSel }),
        servicesNote,
        limitFields,
        accountActionField,
        blockProjectsField,
        ruleNoteOnly)),
    err,
  ] : [
    h('div', { class: 'field-row' },
      field({ label: t('Group name'), control: nameIn }),
      field({ label: t('Group ID'), help: t('Lowercase letters, numbers, hyphens, dots, underscores.'), control: idIn })),
    h('div', { class: 'field-row' },
      field({ label: t('Priority (0–100,000)'), help: prioHelp, control: h('div', { class: 'stack-sm' }, prioIn, prioPresets) }),
      field({ label: t('Linked Google / IAM Group (optional)'), help: t('Auto-syncs membership via Cloud Identity when configured in Caps API.'), control: h('div', null, ggIn, ggDatalist) })),
    field({ label: t('Description'), control: descIn }),
    h('fieldset', { class: 'period-fieldset' },
      h('legend', { class: 'field-label' }, t('Members')),
      h('div', { class: 'stack-sm' },
        h('div', { class: 'row wrap agy-member-controls' }, memberSearchIn, orgPicker, memberCountEl),
        memberListEl,
        h('div', { class: 'row' }, extraEmailsIn, addExtraBtn),
        excludedDetails)),
    h('fieldset', { class: 'period-fieldset' },
      h('legend', { class: 'field-label' }, t('Group cap policy')),
      h('div', { class: 'stack' },
        field({ label: t('Policy action'), control: ruleModeSel }),
        servicesNote,
        limitFields,
        accountActionField,
        blockProjectsField,
        ruleNoteOnly)),
    h('p', { class: 'cell-sub' }, t('Changes to members and priority are saved without an impact check. Adding someone to a group with a cap can suspend them at the next run.')),
    err,
  ];

  const m = openModal({
    title: isInheritedIam
      ? t('Group cap policy: {name}', { name: (existing && existing.name) || (prefill && prefill.name) || ggIn.value })
      : (isUpdate ? t('Edit group: {name}', { name: existing.name || existing.id }) : t('Create priority group')),
    subtitle: isInheritedIam
      ? t('Set priority and raise or lower caps vs. default for this inherited GCP IAM group.')
      : (pol.groupResolution === 'strictest' ? t('The lowest cap of all groups of a person applies. User-level exception rules always take highest precedence.') : t('Lower priority number wins when a user belongs to multiple groups. User-level exception rules always take highest precedence.')),
    wide: true,
    body: (el) => append(el, modalBodyNodes),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), saveBtn]),
  });

  saveBtn.addEventListener('click', async () => {
    err.textContent = '';
    const name = nameIn.value.trim();
    const gid = idIn.value.trim().toLowerCase();
    if (!name) { nameIn.setAttribute('aria-invalid', 'true'); err.textContent = t('Enter a group name.'); nameIn.focus(); return; }
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(gid)) { idIn.setAttribute('aria-invalid', 'true'); err.textContent = t('Enter a valid group ID (lowercase letters, digits, hyphens).'); idIn.focus(); return; }
    const prio = Number(prioIn.value);
    if (!Number.isInteger(prio) || prio < 0 || prio > 100000) { prioIn.setAttribute('aria-invalid', 'true'); err.textContent = t('Priority must be an integer between 0 and 100,000.'); prioIn.focus(); return; }
    const gg = ggIn.value.trim().toLowerCase();
    if (gg && !EMAIL_RE.test(gg)) { ggIn.setAttribute('aria-invalid', 'true'); err.textContent = t('Enter a valid Google Group email address.'); ggIn.focus(); return; }

    // Absorb any un-clicked emails in the extra input box
    parseEmailList(extraEmailsIn.value).filter((e) => EMAIL_RE.test(e)).forEach((e) => {
      state.members.add(e);
      state.excluded.delete(e);
    });

    let capRule = null;
    if (state.ruleMode === 'limit') {
      const cVal = numberOrNull(costIn, false);
      const tVal = numberOrNull(tokIn, true);
      const rVal = numberOrNull(reqIn, true);
      if (Number.isNaN(cVal) || Number.isNaN(tVal) || Number.isNaN(rVal)) {
        err.textContent = t('Caps must be numbers of zero or more (token and request caps are whole numbers).');
        return;
      }
      const pCapsRes = grpProjCapsEd.read();
      if (pCapsRes.error) { err.textContent = pCapsRes.error; return; }
      if (cVal === null && tVal === null && rVal === null && !pCapsRes.value) {
        costIn.setAttribute('aria-invalid', 'true');
        err.textContent = t('Set at least one cap (cost, token or request) or choose No cap rule.');
        costIn.focus();
        return;
      }
      capRule = {
        type: 'limit',
        pool: state.pool,
        costCap: cVal,
        tokenCap: tVal,
        requestCap: rVal,
        scope: state.scope || null,
        projectCaps: pCapsRes.value || null,
        note: ruleNoteIn.value.trim(),
        ...(fine ? { onLimit: onLimit || null, serviceAccountAction: accountAction } : {}),
      };
    } else if (state.ruleMode === 'allow' || state.ruleMode === 'block') {
      const altNote = ruleNoteOnly.querySelector('input');
      capRule = { type: state.ruleMode, note: altNote ? altNote.value.trim() : '' };
      if (state.ruleMode === 'block') {
        // Always sent (an empty list clears the project scope); absent fields are kept as stored by the server.
        capRule.projects = parseProjectList(blockProjectsIn.value);
        if (fine) capRule.serviceAccountAction = accountAction;
      }
    }

    const payload = {
      update: isUpdate,
      id: gid,
      name,
      description: isInheritedIam ? ((existing && existing.description) || '') : descIn.value.trim(),
      priority: prio,
      googleGroup: gg || null,
      members: isInheritedIam ? [] : [...state.members].sort(),
      excluded: [...state.excluded].sort(),
      capRule,
    };

    setBusy(saveBtn, true, t('Saving'));
    try {
      let res = await postConfirmed('/api/v1/governance/antigravity/groups', payload);
      if (!res) { setBusy(saveBtn, false); return; }
      const pending = res.data && res.data.rulePending;
      let capMissing = Boolean(pending);
      if (pending && pending.preview && pending.preview.token && await confirmPending(pending)) {
        const again = await postConfirmed('/api/v1/governance/antigravity/groups', {
          update: true,
          id: gid,
          capRule,
          previewToken: pending.preview.token,
          ...(blocksAccounts(pending.preview) ? { confirmServiceAccountImpact: true } : {}),
        });
        if (again) { res = again; capMissing = false; }
      } else if (pending && pending.preview && !pending.preview.token) {
        await confirmPending(pending);
      }
      const sa = res.data && res.data.serviceAccounts;
      if (sa && sa.unconfirmed.length) toast({ title: t('These service accounts only get an alert'), text: t('{list} joined without a confirmation, so the group does not block them.', { list: sa.unconfirmed.join(', ') }), tone: 'warning', timeout: 12000 });
      const run = res && res.data && res.data.run;
      const note = reconciliationNote(res && res.data && res.data.reconciliation, run);
      if (capMissing) {
        toast({ title: t('The group is saved, its cap is not'), text: note || name, tone: 'warning', timeout: 9000 });
      } else {
        toast({
          title: isUpdate ? t('Group updated') : t('Group created'),
          text: note || t('{name} (priority #{p}) saved with {n} effective members.', { name, p: fmt.int(prio), n: fmt.int((res.data && res.data.group && res.data.group.memberCount) || state.members.size) }),
          tone: 'success',
          timeout: note ? 9000 : 5000,
        });
      }
      scheduleJobRefresh(ctx, run);
      m.close();
      if (onSaved) onSaved();
    } catch (e) {
      setBusy(saveBtn, false);
      showInlineWriteError(err, e);
    }
  });
}

async function openBulkAssignGroupModal(ctx, s, emails, onDone) {
  if (!requireAdmin(t('Add to group'))) return;
  const grpList = ((s.groupsSummary && s.groupsSummary.items) || []).filter((g) => !g.inherited && isNum(g.priority));
  let selectedGid = grpList.length ? grpList[0].id : '';
  let action = 'add_to_group';
  const err = h('div', { class: 'field-error', role: 'alert' });
  const applyBtn = button({ label: t('Apply'), variant: 'primary', disabled: !grpList.length });
  const createNewBtn = button({
    label: t('Create new group with {n} users', { n: fmt.int(emails.length) }),
    icon: 'plus',
    onClick: () => {
      m.close();
      openGroupModal(ctx, s, {
        prefill: { members: emails, priority: 50 },
        iamGroups: s.iamGroups || [],
        onSaved: onDone,
      });
    },
  });

  const m = openModal({
    title: t('Assign {n} users to a group', { n: fmt.int(emails.length) }),
    subtitle: t('Selected users immediately inherit the group\'s priority cap rule (unless overridden by an individual rule).'),
    body: (el) => append(el, [
      grpList.length ? h('div', { class: 'stack' },
        field({
          label: t('Target group'),
          control: selectInput(
            grpList.map((g) => ({ value: g.id, label: `#${g.priority} · ${g.name || g.id} (${t('{n} members', { n: fmt.int(g.memberCount || 0) })})` })),
            selectedGid,
            (v) => { selectedGid = v; },
            { 'aria-label': t('Target group') },
          ),
        }),
        field({
          label: t('Action'),
          control: segmented([
            { value: 'add_to_group', label: t('Add to group') },
            { value: 'remove_from_group', label: t('Remove from group') },
          ], action, (v) => { action = v; }),
        }),
        h('div', { class: 'row' }, createNewBtn))
        : emptyState({
          icon: 'users', compact: true,
          title: t('No groups yet'),
          body: t('Create a new priority group with the {n} selected user(s) right away.', { n: fmt.int(emails.length) }),
          action: createNewBtn,
        }),
      h('p', { class: 'cell-sub' }, emails.slice(0, 10).join(', ') + (emails.length > 10 ? ` (+${emails.length - 10})` : '')),
      err]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), grpList.length ? applyBtn : null]),
  });

  applyBtn.addEventListener('click', async () => {
    if (!selectedGid) return;
    err.textContent = '';
    setBusy(applyBtn, true, t('Saving'));
    try {
      const res = await postConfirmed('/api/v1/governance/antigravity/bulk-action', { action, groupId: selectedGid, emails });
      if (!res) { setBusy(applyBtn, false); return; }
      const run = res && res.data && res.data.run;
      toast({
        title: action === 'add_to_group' ? t('Users added to group') : t('Users removed from group'),
        text: enforcementRunNote(run) || t('{n} users updated.', { n: fmt.int(emails.length) }),
        tone: 'success',
      });
      scheduleJobRefresh(ctx, run);
      m.close();
      if (onDone) onDone();
    } catch (e) {
      setBusy(applyBtn, false);
      showInlineWriteError(err, e);
    }
  });
}

async function openBulkCapModal(ctx, s, emails, onDone) {
  if (!requireAdmin(t('Set bulk cap'))) return;
  const policy = s.policy || {};
  const ccy = ccyOf(policy);
  let scope = 'permanent';
  const costIn = textInput({ value: '', type: 'number', placeholder: t('Empty keeps default · 0 = unlimited'), attrs: { min: 0, step: 'any' } });
  const tokIn = textInput({ value: '', type: 'number', placeholder: t('Empty keeps default'), attrs: { min: 0, step: 1000 } });
  const reqIn = textInput({ value: '', type: 'number', placeholder: t('Empty keeps default'), attrs: { min: 0, step: 10 } });
  const noteIn = textInput({ value: '', placeholder: t('Reason (optional)'), attrs: { maxlength: 200 } });
  const err = h('div', { class: 'field-error', role: 'alert' });
  const applyBtn = button({ label: t('Apply cap to {n} users', { n: fmt.int(emails.length) }), variant: 'primary' });
  const periodEnd = allowEndOf(policy);

  const m = openModal({
    title: t('Set cap for {n} users', { n: fmt.int(emails.length) }),
    subtitle: t('Creates an individual cap rule for each selected user. Individual rules override both group rules and the global default policy.'),
    body: (el) => append(el, [
      h('div', { class: 'field-row' },
        field({ label: t('Cost cap ({ccy})', { ccy }), control: costIn }),
        field({
          label: t('Duration'),
          control: selectInput([
            { value: 'permanent', label: t('No expiry') },
            { value: 'period', label: periodEnd ? t('Until the cap period ends ({time})', { time: fmt.dateTimeDay(periodEnd) }) : t('This settlement period only') },
          ], scope, (v) => { scope = v; }),
        })),
      h('div', { class: 'field-row' },
        field({ label: t('Token cap'), control: tokIn }),
        field({ label: t('Request cap'), control: reqIn })),
      field({ label: t('Note'), control: noteIn }),
      h('p', { class: 'cell-sub' }, emails.slice(0, 10).join(', ') + (emails.length > 10 ? ` (+${emails.length - 10})` : '')),
      autoRunNote(policy),
      err]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), applyBtn]),
  });

  applyBtn.addEventListener('click', async () => {
    err.textContent = '';
    const costCap = numberOrNull(costIn, false);
    const tokenCap = numberOrNull(tokIn, true);
    const requestCap = numberOrNull(reqIn, true);
    if (Number.isNaN(costCap) || Number.isNaN(tokenCap) || Number.isNaN(requestCap)) {
      err.textContent = t('Caps must be numbers of zero or more (token and request caps are whole numbers).');
      return;
    }
    if (costCap === null && tokenCap === null && requestCap === null) {
      err.textContent = t('Set at least one cap (cost, token or request).');
      return;
    }
    setBusy(applyBtn, true, t('Applying'));
    try {
      const res = await postAction('/api/v1/governance/antigravity/bulk-action', {
        action: 'limit', emails, scope, costCap, tokenCap, requestCap, note: noteIn.value.trim(),
      });
      const results = (res.data && res.data.results) || [];
      const isUnk = (r) => Boolean(r && (r.status === 'unknown' || r.resultUnknown === true));
      const done = results.filter((r) => r && r.status === 'applied').length;
      const unknown = results.filter(isUnk);
      const other = [...unknown, ...results.filter((r) => r && r.status !== 'applied' && !isUnk(r))];
      const run = res.data && res.data.run;
      toast({
        title: unknown.length
          ? t('Bulk cap: {n} applied, {u} unknown', { n: fmt.int(done), u: fmt.int(unknown.length) })
          : t('Bulk cap applied to {n} users', { n: fmt.int(done) }),
        text: [enforcementRunNote(run), ...other.map((r) => `${r.email}: ${serverText(r.message)}`)].filter(Boolean).join(' ') || null,
        tone: other.length ? 'warning' : 'success',
        timeout: unknown.length ? 12000 : (other.length ? 9000 : 5000),
      });
      scheduleJobRefresh(ctx, run);
      m.close();
      if (onDone) onDone();
    } catch (e) {
      setBusy(applyBtn, false);
      showInlineWriteError(err, e);
    }
  });
}

async function runBulkSimpleAction(ctx, s, emails, action, onDone) {
  const labels = {
    allow: { title: t('Allow {n} users', { n: fmt.int(emails.length) }), msg: t('Adds an allow rule and restores access for all {n} selected users.', { n: fmt.int(emails.length) }), confirm: t('Allow'), tone: 'primary', reqText: null },
    block: { title: t('Block {n} users', { n: fmt.int(emails.length) }), msg: t('Immediately denies the services of the cap policy to {n} selected users. Dashboard administrators, your own account and service accounts are skipped.', { n: fmt.int(emails.length) }), confirm: t('Block'), tone: 'danger', reqText: 'BLOCK' },
    clear_rule: { title: t('Clear individual rules for {n} users', { n: fmt.int(emails.length) }), msg: t('Removes individual exception rules for {n} selected users so they fall back to their priority group or global default policy.', { n: fmt.int(emails.length) }), confirm: t('Clear rules'), tone: 'danger', reqText: null },
  };
  const spec = labels[action];
  if (!spec || !requireAdmin(spec.title)) return;
  const ok = await confirmDialog({
    title: spec.title,
    message: spec.msg,
    details: h('p', { class: 'cell-sub' }, emails.slice(0, 12).join(', ') + (emails.length > 12 ? ` (+${emails.length - 12})` : '')),
    confirmLabel: spec.confirm,
    tone: spec.tone,
    requireText: spec.reqText,
  });
  if (!ok) return;
  try {
    const res = await postAction('/api/v1/governance/antigravity/bulk-action', { action, emails });
    const results = (res.data && res.data.results) || [];
    const isUnk = (r) => Boolean(r && (r.status === 'unknown' || r.resultUnknown === true));
    const done = results.filter((r) => r && r.status === 'applied').length;
    const unknown = results.filter(isUnk);
    const other = [...unknown, ...results.filter((r) => r && r.status !== 'applied' && !isUnk(r))];
    const run = res.data && res.data.run;
    toast({
      title: unknown.length
        ? t('Bulk action: {n} applied, {u} unknown', { n: fmt.int(done), u: fmt.int(unknown.length) })
        : t('Bulk action completed ({n}/{total})', { n: fmt.int(done), total: fmt.int(results.length) }),
      text: [enforcementRunNote(run), ...other.map((r) => `${r.email}: ${serverText(r.message)}`)].filter(Boolean).join(' ') || null,
      tone: other.length ? 'warning' : 'success',
      timeout: unknown.length ? 12000 : (other.length ? 9000 : 5000),
    });
    scheduleJobRefresh(ctx, run);
    if (onDone) onDone();
  } catch (err) {
    toast(writeErrorToast(err, t('Action refused')));
  }
}

/* ------------------------------------------------------------------ live enforcement pipeline & G1-G7 strip */

function shortGateCode(id) {
  const m = String(id || '').match(/^G\d+/i);
  return m ? m[0].toUpperCase() : String(id || DASH).slice(0, 6);
}

function liveEnforcementPipelineStrip(ctx, s, hooks, goTab) {
  const policy = s.policy || {};
  const enforcement = s.enforcement || {};
  const plan = s.plan || {};
  const prereq = s.prerequisites || {};
  const totals = s.totals || {};
  const users = Array.isArray(s.users) ? s.users : [];
  const mode = policy.enforcementMode || 'manual';
  const live = mode === 'auto';
  const backend = backendOf(s);
  const last = enforcement.lastRun || null;
  const gates = Array.isArray(s.gates) && s.gates.length
    ? s.gates
    : (Array.isArray(enforcement.gates) ? enforcement.gates : []);
  const gateFails = gates.filter((g) => g && (g.status === 'fail' || g.status === 'failed')).length;
  const gateWarns = gates.filter((g) => g && g.status === 'warn').length;
  const gatePass = gates.filter((g) => g && g.status === 'pass').length;
  const usageUnavailable = s.usageSource === 'unavailable';
  const telemetryMissing = prereq.telemetryDetected === false;
  const overCap = isNum(totals.overCap) ? totals.overCap : users.filter((u) => u && u.overCap).length;
  const suspended = users.filter((u) => u && (u.state === SUSPENDED || u.state === 'BLOCKED_BY_ADMIN'
    || u.state === 'ALL_AI_BLOCKED' || (u.aiBlocked && u.aiBlocked.active))).length;

  const stages = [
    {
      iconName: 'database',
      label: t('Log ingestion'),
      tone: usageUnavailable ? 'danger' : (telemetryMissing ? 'warn' : 'ok'),
      sub: usageUnavailable ? t('Usage source unavailable')
        : (telemetryMissing ? t('Waiting for telemetry') : t('{n} users metered', { n: fmt.int(users.length) })),
    },
    {
      iconName: 'gauge',
      label: t('Cap evaluation'),
      tone: overCap > 0 ? 'warn' : 'ok',
      sub: overCap > 0 ? t('{n} over cap', { n: fmt.int(overCap) }) : t('All within caps'),
    },
    {
      iconName: 'shield',
      label: t('Safety gates G1\u2013G7'),
      tone: (plan.aborted || gateFails > 0) ? 'danger' : (gateWarns > 0 ? 'warn' : 'ok'),
      sub: gates.length ? t('{p}/{n} passed', { p: fmt.int(gatePass), n: fmt.int(gates.length) }) : t('Safety gates pending'),
    },
    {
      iconName: 'lock',
      label: t('IAM Deny enforce / restore'),
      tone: backend === 'notify_only' ? 'muted' : (live ? (suspended > 0 ? 'danger' : 'ok') : 'warn'),
      sub: backend === 'notify_only' ? t('Notify only')
        : (live ? t('{n} suspended', { n: fmt.int(suspended) }) : t('Awaiting review')),
    },
  ];

  const flow = h('div', { class: 'ag-flow', role: 'list', 'aria-label': t('Enforcement pipeline') });
  stages.forEach((st, i) => {
    if (i > 0) {
      const link = h('div', { class: ['ag-flow-link', stages[i - 1].tone === 'danger' ? 'broken' : ''], 'aria-hidden': 'true' },
        h('span', { class: 'ag-flow-packet' }));
      link.style.setProperty('--i', String(i));
      flow.append(link);
    }
    const node = h('div', { class: ['ag-flow-node', st.tone], role: 'listitem' },
      h('span', { class: 'ag-flow-icon' }, icon(st.iconName, { size: 17 })),
      h('div', { class: 'ag-flow-text' },
        h('span', { class: 'ag-flow-step' }, t('Step {n}', { n: i + 1 })),
        h('span', { class: 'ag-flow-label' }, st.label),
        h('span', { class: 'ag-flow-sub' }, st.sub)));
    node.style.setProperty('--i', String(i));
    flow.append(node);
  });

  const gateGrid = h('div', { class: 'ag-gate-grid', role: 'list', 'aria-label': t('Safety gates') });
  if (gates.length) {
    gates.forEach((g, i) => {
      const key = g.id === 'G1_POLICY_READABLE' && backend === 'iam_deny' ? 'G1_DENY_POLICY_READABLE' : g.id;
      const txt = GATE_TEXT[key] || [g.id, ''];
      const tone = gateTone(g.status);
      const detail = g.detail ? serverText(g.detail) : t(txt[1]);
      const tile = h('button', {
        type: 'button',
        role: 'listitem',
        class: ['ag-gate-tile', tone],
        title: `${String(g.id || '').split('_')[0]} \u00b7 ${t(txt[0])}${detail ? ` \u2014 ${detail}` : ''}`,
        onclick: () => goTab('operations'),
      },
      h('span', { class: 'ag-gate-top' },
        h('span', { class: 'ag-gate-code' }, shortGateCode(g.id)),
        h('span', { class: 'ag-gate-ico', 'aria-hidden': 'true' }, icon(tone === 'pass' ? 'check' : (tone === 'warn' ? 'info' : 'x'), { size: 11 }))),
      h('span', { class: 'ag-gate-name' }, t(txt[0])));
      tile.style.setProperty('--i', String(i));
      gateGrid.append(tile);
    });
  } else {
    gateGrid.append(h('span', { class: 'ag-cc-meta' }, t('Safety gates pending')));
  }

  const livePill = h('span', {
    class: ['ag-live-pill', live ? 'auto' : 'manual'],
    title: live
      ? t('Automatic enforcement engine is active')
      : t('Manual review mode: over-cap users wait for administrator review'),
  },
  h('span', { class: 'ag-pulse-dot', 'aria-hidden': 'true' }),
  live ? t('Enforcement engine active') : t('Manual review mode'));

  const forceOpen = Boolean(plan.aborted || gateFails > 0);
  let isOpen = forceOpen || readStorage(PIPE_OPEN_KEY) === '1';

  const lastRunText = last ? t('Last run {when}', { when: fmt.relative(last.at) }) : t('Not run yet');
  const gateChipTone = (plan.aborted || gateFails > 0) ? 'danger' : (gateWarns > 0 ? 'warn' : 'ok');
  const gateChipLabel = gates.length
    ? (gateFails > 0
      ? t('{f}/{n} gates failed', { f: fmt.int(gateFails), n: fmt.int(gates.length) })
      : t('{p}/{n} gates passed', { p: fmt.int(gatePass), n: fmt.int(gates.length) }))
    : t('Safety gates pending');
  const suspendedTone = suspended > 0 ? 'danger' : 'neutral';
  const suspendedLabel = t('{n} suspended', { n: fmt.int(suspended) });

  const compactChips = h('div', { class: 'ag-cc-chips', role: 'status' },
    h('button', {
      type: 'button',
      class: ['ag-cc-chip', `tone-${gateChipTone}`],
      title: t('Open safety gates in Policy & operations'),
      onclick: () => goTab('operations'),
    }, icon(gateChipTone === 'ok' ? 'check' : (gateChipTone === 'warn' ? 'alert-triangle' : 'x'), { size: 11 }), gateChipLabel),
    h('span', { class: ['ag-cc-chip', `tone-${suspendedTone}`] }, icon('lock', { size: 11 }), suspendedLabel),
    h('span', {
      class: 'ag-cc-chip tone-muted',
      title: last ? runSummary(last) : t('No enforcement run recorded yet'),
    }, icon('clock', { size: 11 }), lastRunText));

  const lastRunMeta = h('span', {
    class: 'ag-cc-meta',
    title: last ? runSummary(last) : t('No enforcement run recorded yet'),
  }, icon('clock', { size: 12 }), lastRunText);

  const quickRunBtn = button({
    label: t('Enforce now'),
    icon: 'zap',
    size: 'sm',
    variant: 'primary',
    disabled: Boolean(isAdmin() && plan.aborted),
    title: plan.aborted ? t('A safety gate failed. Resolve it before running enforcement.') : t('Run enforcement now'),
    onClick: () => {
      if (!requireAdmin(t('Run enforcement now'), 'resourcemanager.projects.setIamPolicy')) return;
      runEnforce(ctx, s, false, quickRunBtn, hooks);
    },
  });
  const guideBtn = button({
    label: t('Policy guide'),
    icon: 'info',
    size: 'sm',
    variant: 'ghost',
    onClick: () => goTab('operations'),
  });

  const bodyId = `ag-cc-body-${Date.now()}`;
  const toggleBtn = h('button', {
    type: 'button',
    class: ['btn', 'btn-sm', 'btn-ghost', 'ag-cc-toggle'],
    'aria-expanded': isOpen ? 'true' : 'false',
    'aria-controls': bodyId,
  });

  const titleText = h('div', { class: 'ag-cc-title-text' },
    h('span', { class: 'ag-cc-eyebrow' }, t('Live enforcement pipeline')),
    h('span', { class: 'ag-cc-headline' }, live
      ? t('Caps are enforced automatically through IAM Deny v2')
      : t('Over-cap users wait for administrator review')));

  const collapseInner = h('div', { class: 'ag-cc-collapse-inner' },
    flow,
    h('div', { class: 'ag-cc-gates' },
      h('span', { class: 'ag-cc-gates-label' }, icon('shield', { size: 12 }), t('Safety gates')),
      gateGrid));
  const collapseWrap = h('div', { id: bodyId, class: 'ag-cc-collapse' }, collapseInner);

  const section = h('section', {
    class: ['ag-cc', live ? 'is-live' : 'is-manual', isOpen ? '' : 'is-collapsed'],
    'aria-label': t('Live enforcement pipeline'),
  },
  h('span', { class: 'ag-cc-aurora', 'aria-hidden': 'true' }, h('span', { class: 'ag-orb a' }), h('span', { class: 'ag-orb b' })),
  h('div', { class: 'ag-cc-head' },
    h('div', { class: 'ag-cc-title' }, livePill, titleText, compactChips),
    h('div', { class: 'ag-cc-actions' }, lastRunMeta, guideBtn, toggleBtn, quickRunBtn)),
  collapseWrap);

  const syncOpen = () => {
    section.classList.toggle('is-collapsed', !isOpen);
    toggleBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    collapseWrap.setAttribute('aria-hidden', isOpen ? 'false' : 'true');
    collapseWrap.inert = !isOpen;
    compactChips.hidden = isOpen;
    titleText.hidden = !isOpen;
    lastRunMeta.hidden = !isOpen;
    guideBtn.hidden = !isOpen;
    mount(toggleBtn,
      h('span', null, isOpen ? t('Collapse') : t('Expand details')),
      icon(isOpen ? 'chevron-up' : 'chevron-down', { size: 14 }));
  };
  toggleBtn.addEventListener('click', () => {
    isOpen = !isOpen;
    writeStorage(PIPE_OPEN_KEY, isOpen ? '1' : '0');
    syncOpen();
  });
  syncOpen();
  return section;
}

/* ------------------------------------------------------------------ shared visual primitives */

/** "How it works" banner: one-line explanation plus numbered flow so customers see where and how a control acts. */
function agHowItWorks({ iconName, title, text, steps = [], actions = [] }) {
  const acts = (actions || []).filter(Boolean);
  return h('section', { class: 'ag-how' },
    h('div', { class: 'ag-how-main' },
      h('span', { class: 'ag-how-icon', 'aria-hidden': 'true' }, icon(iconName, { size: 18 })),
      h('div', { class: 'ag-how-text' },
        h('span', { class: 'ag-how-title' }, title),
        h('span', { class: 'ag-how-desc' }, text)),
      acts.length ? h('div', { class: 'ag-how-actions' }, ...acts) : null),
    steps.length ? h('ol', { class: 'ag-how-steps' }, steps.map((st, i) => {
      const li = h('li', { class: 'ag-how-step' },
        h('span', { class: 'ag-how-num' }, String(i + 1)),
        h('span', { class: 'ag-how-label' }, st));
      li.style.setProperty('--i', String(i));
      return li;
    })) : null);
}

function agKpi({ label, value, sub, iconName, tone = 'accent', extra = null, index = 0 }) {
  const el = h('div', { class: ['ag-kpi', `tone-${tone}`] },
    h('div', { class: 'ag-kpi-main' },
      h('div', { class: 'ag-kpi-top' },
        h('span', { class: 'ag-kpi-label' }, label),
        h('span', { class: 'ag-kpi-icon', 'aria-hidden': 'true' }, icon(iconName, { size: 15 }))),
      h('div', { class: 'ag-kpi-value' }, value),
      sub ? h('div', { class: 'ag-kpi-sub' }, sub) : null),
    extra);
  el.style.setProperty('--i', String(index));
  return el;
}

function agPctText(pct) {
  const v = Number(pct) || 0;
  if (v > 0 && v < 1) return '<1%';
  return `${Math.round(v)}%`;
}

/** Animated conic ring gauge (0-100). */
function agRing(pct, tone, label, size = 'md') {
  const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
  const ring = h('div', { class: ['ag-ring', `tone-${tone}`, `size-${size}`], role: 'img', 'aria-label': label },
    h('span', { class: 'ag-ring-val' }, label));
  ring.style.setProperty('--p', String(clamped));
  return ring;
}

function agCalm(title, sub) {
  return h('div', { class: 'ag-calm' },
    h('span', { class: 'ag-calm-icon', 'aria-hidden': 'true' }, icon('check', { size: 18 })),
    h('div', { class: 'ag-calm-text' },
      h('span', { class: 'ag-calm-title' }, title),
      sub ? h('span', { class: 'ag-calm-sub' }, sub) : null));
}

/* ------------------------------------------------------------------ operations quick guide */

function opsFourAxisGuideCard(goTab) {
  const axes = [
    { tab: 'usage', iconName: 'user', tone: 'accent', title: t('User caps'), desc: t('Per-user token, request & cost caps with automatic or manual suspension.') },
    { tab: 'groups', iconName: 'users', tone: 'violet', title: t('Group caps'), desc: t('Priority group tiers and inherited GCP IAM / Cloud Identity groups.') },
    { tab: 'projects', iconName: 'shield', tone: 'cyan', title: t('Project hard caps'), desc: t('Monthly project spend hard caps enforced via IAM Deny v2 with 1-click lift.') },
  ];
  return card({
    title: t('Governance quick guide'),
    subtitle: t('Jump directly to each control axis to configure user caps, groups, or project hard limits.'),
    body: h('div', { class: 'ag-axis-grid' }, axes.map((a, i) => {
      const tile = h('button', { type: 'button', class: ['ag-axis-tile', `tone-${a.tone}`], onclick: () => goTab(a.tab) },
        h('span', { class: 'ag-axis-num', 'aria-hidden': 'true' }, `0${i + 1}`),
        h('span', { class: 'ag-axis-tile-icon', 'aria-hidden': 'true' }, icon(a.iconName, { size: 18 })),
        h('span', { class: 'ag-axis-tile-title' }, a.title),
        h('span', { class: 'ag-axis-tile-desc' }, a.desc),
        h('span', { class: 'ag-axis-tile-link' }, t('Open tab'), icon('arrow-right', { size: 12 })));
      tile.style.setProperty('--i', String(i));
      return tile;
    })),
  });
}

/** Permanent multi-project Caps API connection / exclusion card in the Policy & operations tab. */
function projectCoverageOpsCard(ctx, s) {
  const admin = isAdmin();
  const cov = (s && s.projectCoverage) || {};
  const policy = (s && s.policy) || {};
  const uncovered = Array.isArray(cov.uncovered) ? cov.uncovered.filter(Boolean) : [];
  const coveredList = Array.isArray(cov.covered) ? cov.covered : [];
  const coveredCount = isNum(cov.coveredCount) ? cov.coveredCount : coveredList.length;
  const totalCount = isNum(cov.totalProjects) ? cov.totalProjects : (coveredCount + uncovered.length);
  const scopeRaw = policy.capScope || cov.capScope || 'total';

  const manageBtn = admin ? button({
    label: t('Connect / Exclude'),
    icon: 'sliders',
    size: 'sm',
    variant: uncovered.length > 0 ? 'primary' : 'secondary',
    onClick: () => openCapsOnboardingModal(ctx, {
      projects: uncovered,
      onChanged: () => ctx.rerender(),
    }),
  }) : null;

  const statsStrip = h('div', { class: 'ag-cov-stats' },
    h('div', { class: 'ag-cov-stat' },
      h('span', { class: 'ag-cov-stat-label' }, t('Covered')),
      h('span', { class: 'ag-cov-stat-val text-success' }, fmt.int(coveredCount))),
    h('div', { class: 'ag-cov-stat' },
      h('span', { class: 'ag-cov-stat-label' }, t('Not covered')),
      h('span', { class: ['ag-cov-stat-val', uncovered.length > 0 ? 'text-warning' : ''] }, fmt.int(uncovered.length))),
    h('div', { class: 'ag-cov-stat' },
      h('span', { class: 'ag-cov-stat-label' }, t('Project scope')),
      h('span', { class: 'ag-cov-stat-val' }, scopeRaw === 'per_project' ? t('Per project') : t('Total (all projects)'))));

  const statusContent = uncovered.length > 0
    ? h('div', { class: 'ag-cov-uncovered' },
      h('div', { class: 'row wrap' },
        badge(t('{n} uncovered', { n: fmt.int(uncovered.length) }), 'warning', { dot: true, size: 'sm' }),
        ...uncovered.map((pid) => h('span', { class: 'ag-chip' }, pid))),
      h('span', { class: 'cell-sub' }, t('Connect uncovered projects to Caps API IAM or exclude temporary test projects from workspace scans.')))
    : agCalm(
      totalCount > 0
        ? t('All {n} active workspace projects are covered by Caps API.', { n: fmt.int(totalCount) })
        : t('All active workspace projects are covered by Caps API'),
      t('Connect uncovered projects to Caps API IAM or exclude temporary test projects from workspace scans.'));

  return card({
    title: t('Caps API multi-project management (Connect / Exclude)'),
    subtitle: t('Connect uncovered projects to Caps API IAM or exclude temporary test projects from workspace scans.'),
    actions: manageBtn,
    cls: 'ag-cov-card',
    body: h('div', { class: 'stack' }, statsStrip, statusContent),
  });
}

/* ------------------------------------------------------------------ tab: project hard caps */

const PROJECT_CAP_SERVICE_META = {
  antigravity: {
    label: 'Antigravity',
    api: 'businessaicode.googleapis.com',
  },
  gemini_platform: {
    label: 'Gemini Platform (Vertex AI)',
    api: 'aiplatform.googleapis.com',
  },
  gemini_enterprise: {
    label: 'Gemini Enterprise',
    api: 'discoveryengine.googleapis.com',
  },
};

const PROJECT_CAP_SERVICE_ALIASES = {
  vertex_ai: 'gemini_platform',
  vertex: 'gemini_platform',
  agent_platform: 'gemini_platform',
};

const DEFAULT_PROJECT_CAP_SERVICES = [
  'antigravity',
  'gemini_platform',
  'gemini_enterprise',
];

function normalizeProjectCapService(svc) {
  const key = String(svc || '').trim().toLowerCase();
  if (!key) return '';
  return PROJECT_CAP_SERVICE_ALIASES[key] || key;
}

function normalizeProjectCapItem(raw, defaultCcy) {
  const p = raw && typeof raw === 'object' ? raw : {};
  const projectId = String(p.projectId || p.project || p.id || '').trim();
  const amount = isNum(p.amount) ? p.amount : (isNum(p.cap) ? p.cap : null);
  const hasCap = typeof p.hasCap === 'boolean' ? p.hasCap : (isNum(amount) && amount > 0);
  const spent = isNum(p.spent) ? p.spent : 0;
  const capCcyNorm = String(p.currency || defaultCcy || 'USD').toUpperCase();
  const spentCcyNorm = String(p.spentCurrency || capCcyNorm).toUpperCase();
  const sameCcy = capCcyNorm === spentCcyNorm;
  let pct = isNum(p.utilizationPct)
    ? p.utilizationPct
    : (hasCap && amount > 0 && sameCcy ? (spent / amount) * 100 : null);
  if (pct !== null && (!Number.isFinite(pct) || pct < 0)) pct = 0;
  // A cap lifted for this period is not paused, even while its deny policy is still being removed (releasing).
  const lifted = Boolean(p.lifted);
  const releasing = Boolean(p.releasing);
  const paused = !lifted && Boolean(p.paused || p.state === 'paused' || p.state === 'enforced');
  let state = p.state || '';
  if (!state) {
    if (paused) state = 'paused';
    else if (!hasCap) state = 'uncapped';
    else if (isNum(pct) && pct >= 80) state = 'warning';
    else state = 'active';
  }
  const services = Array.isArray(p.services) ? p.services.filter(Boolean) : [];
  const topModels = normalizeModelList(p.topModels || p.models || []);
  const users = Array.isArray(p.users) ? p.users.filter((x) => x && typeof x === 'object') : [];
  const groups = Array.isArray(p.groups) ? p.groups.filter((x) => x && typeof x === 'object') : [];
  return {
    projectId,
    role: p.role === 'hub' ? 'hub' : 'spoke',
    hasCap,
    amount,
    spent,
    tokens: isNum(p.tokens) ? p.tokens : null,
    requests: isNum(p.requests) ? p.requests : null,
    failedRequests: isNum(p.failedRequests) ? p.failedRequests : null,
    providerMetering: p.providerMetering || null,
    utilizationPct: pct,
    state,
    paused,
    lifted,
    releasing,
    action: hasCap ? (p.action || 'hard_cap') : null,
    currency: p.currency || defaultCcy || 'USD',
    spentCurrency: p.spentCurrency || null,
    breakdownCurrency: p.breakdownCurrency || null,
    spentInCapCurrency: isNum(p.spentInCapCurrency) ? p.spentInCapCurrency : null,
    services,
    topModels,
    users,
    groups,
    noIdentity: p.noIdentity || null,
    unmeteredRequests: p.unmeteredRequests || null,
    serviceAccounts: p.serviceAccounts || null,
    exemptIdentities: Array.isArray(p.exemptIdentities) ? p.exemptIdentities : [],
    updatedAt: p.updatedAt || null,
  };
}

/** Resolves project drill-down (models, groups, users) preferring BFF data with client-side fallback from status.users. */
function resolveProjectDrilldown(p, s, singleProject = false) {
  const pid = String((p && p.projectId) || '').trim().toLowerCase();
  const statusUsers = Array.isArray(s && s.users) ? s.users : [];
  const groupsItems = Array.isArray(s && s.groupsSummary && s.groupsSummary.items) ? s.groupsSummary.items : [];
  const accountByEmail = new Map(((s && s.serviceAccounts) || []).map((u) => [u.email, u]));
  const accountFlags = (u) => (u ? { protected: u.protected, protectedReason: u.protectedReason, onLimit: u.onLimit } : {});
  const incomplete = new Map(statusUsers.concat((s && s.serviceAccounts) || []).filter((u) => u.unmeteredRequests).map((u) => [u.email, u.unmeteredRequests]));
  const flagsOf = (em) => ({ ...accountFlags(accountByEmail.get(em)), unmeteredRequests: incomplete.get(em) || null });
  const userByEmail = new Map();
  statusUsers.forEach((u) => {
    const em = String((u && u.email) || '').trim().toLowerCase();
    if (em) userByEmail.set(em, u);
  });
  const groupNameById = new Map();
  groupsItems.forEach((g) => {
    if (g && g.id) groupNameById.set(String(g.id), g.name || g.id);
  });

  const matchedFallbackUsers = statusUsers.filter((u) => {
    if (!u || !u.email) return false;
    const pids = userProjectIds(u);
    if (pids.length) return pids.includes(pid);
    return singleProject && ((u.tokens || 0) > 0 || (u.requests || 0) > 0 || (isNum(u.estimatedCost) && u.estimatedCost > 0));
  });

  let users = [];
  if (Array.isArray(p.users) && p.users.length) {
    users = p.users.map((u) => {
      const em = String(u.email || '').trim().toLowerCase();
      const su = userByEmail.get(em);
      const rawGroups = Array.isArray(u.groups) && u.groups.length ? u.groups : ((su && Array.isArray(su.groups)) ? su.groups : []);
      const groupNames = rawGroups.map((g) => {
        if (typeof g === 'string') return groupNameById.get(g) || g;
        return (g && (g.name || g.groupName || g.id || g.groupId)) || '';
      }).filter(Boolean);
      const models = normalizeModelList(u.models || u.byModel || (su && su.byModel) || []);
      const cost = isNum(u.cost) ? u.cost : (isNum(u.spent) ? u.spent : (isNum(u.estimatedCost) ? u.estimatedCost : 0));
      return {
        uid: u.uid || (su && su.uid) || null,
        email: em || u.email || '',
        principalType: u.principalType || null,
        ...flagsOf(em),
        ...(u.protected ? { protected: true, protectedReason: u.protectedReason } : {}),
        tokens: Number(u.tokens || 0),
        requests: Number(u.requests || 0),
        cost,
        groups: groupNames,
        models,
        ...sumMetering([u]),
      };
    }).filter((u) => u.email);
  } else if (matchedFallbackUsers.length) {
    users = matchedFallbackUsers.map((su) => {
      const groupNames = (Array.isArray(su.groups) ? su.groups : []).map((g) => (typeof g === 'string' ? (groupNameById.get(g) || g) : (g && (g.name || g.id)))).filter(Boolean);
      return {
        uid: su.uid || null,
        email: String(su.email || '').trim().toLowerCase(),
        tokens: Number(su.tokens || 0),
        requests: Number(su.requests || 0),
        cost: isNum(su.estimatedCost) ? su.estimatedCost : 0,
        groups: groupNames,
        models: normalizeModelList(su.byModel || []),
        ...sumMetering([su]),
      };
    });
  }
  users.sort((a, b) => (b.cost - a.cost) || (b.tokens - a.tokens));

  let topModels = normalizeModelList(p.topModels);
  if (!topModels.length && users.length) {
    topModels = normalizeModelList(users.flatMap((u) => u.models || []));
  }

  let groups = [];
  if (Array.isArray(p.groups) && p.groups.length) {
    groups = p.groups.map((g) => {
      const gUsers = (Array.isArray(g.users) ? g.users : []).map((gu) => {
        const em = String((gu && gu.email) || '').trim().toLowerCase();
        const su = userByEmail.get(em);
        const spentVal = isNum(gu.spent) ? gu.spent : (isNum(gu.cost) ? gu.cost : (isNum(gu.estimatedCost) ? gu.estimatedCost : 0));
        return {
          uid: (gu && gu.uid) || (su && su.uid) || null,
          email: em,
          principalType: (gu && gu.principalType) || null,
          ...flagsOf(em),
          ...(gu && gu.protected ? { protected: true, protectedReason: gu.protectedReason } : {}),
          spent: spentVal,
          tokens: Number((gu && gu.tokens) || 0),
          requests: Number((gu && gu.requests) || 0),
          models: normalizeModelList((gu && (gu.models || gu.byModel)) || []),
          ...sumMetering([gu]),
        };
      }).filter((gu) => gu.email).sort((a, b) => (b.spent - a.spent) || (b.tokens - a.tokens));
      const gSpent = isNum(g.spent) ? g.spent : (isNum(g.cost) ? g.cost : gUsers.reduce((acc, u) => acc + (u.spent || 0), 0));
      const gTokens = isNum(g.tokens) ? g.tokens : gUsers.reduce((acc, u) => acc + (u.tokens || 0), 0);
      return {
        groupId: String(g.groupId || g.id || g.groupName || g.name || ''),
        groupName: String(g.groupName || g.name || groupNameById.get(g.groupId || g.id) || g.groupId || g.id || ''),
        memberCount: isNum(g.memberCount) ? g.memberCount : gUsers.length,
        spent: gSpent,
        tokens: gTokens,
        users: gUsers,
        ...sumMetering(gUsers),
      };
    }).filter((g) => g.groupName);
  } else if (users.length) {
    const byGrp = new Map();
    users.forEach((u) => {
      const gList = u.groups && u.groups.length ? u.groups : [];
      gList.forEach((gName) => {
        const key = String(gName);
        if (!byGrp.has(key)) byGrp.set(key, { groupId: key, groupName: key, memberCount: 0, spent: 0, tokens: 0, users: [] });
        const acc = byGrp.get(key);
        acc.memberCount += 1;
        acc.spent += u.cost || 0;
        acc.tokens += u.tokens || 0;
        acc.users.push({ uid: u.uid, email: u.email, spent: u.cost || 0, tokens: u.tokens || 0, requests: u.requests || 0, models: u.models || [], ...sumMetering([u]) });
      });
    });
    groups = [...byGrp.values()].map((g) => ({ ...g, ...sumMetering(g.users) }));
  }
  groups.sort((a, b) => (b.spent - a.spent) || (b.tokens - a.tokens));

  return { topModels, groups, users };
}

/** Usage whose logs name no caller, for example calls with an API key: no personal cap can stop it. */
function noIdentityNote(p, ccy) {
  const n = p.noIdentity;
  if (!n) return null;
  const el = banner({
    tone: 'info',
    title: t('No identity: {v} \u00b7 {n} requests', { v: money(n.cost || 0, ccy), n: fmt.int(n.requests) }),
    text: t('These calls name no person or service account (for example API keys), so no personal cap can stop them. Use the project cap to limit them.'),
  });
  el.setAttribute('data-testid', 'no-identity');
  return el;
}

/** What the project hard cap does to service accounts, and what the identities it never stops have spent. */
function projectAccountsNote(p, ccy, users) {
  if (!p.hasCap || p.action === 'notify') return null;
  const accounts = stoppedByCap(users, p.serviceAccounts, p.exemptIdentities);
  const parts = [];
  if (p.serviceAccounts === 'exempt') parts.push(h('p', null, t('Your service accounts and agents keep running when this cap is reached.')));
  if (accounts.length) parts.push(h('p', null, t('When this cap is reached, these service accounts and agents stop as well: {list}', { list: accounts.join(', ') })));
  if (p.exemptIdentities.length) {
    parts.push(h('p', null, t('Not stopped by this cap, spent this period: {list}', { list: p.exemptIdentities.map((e) => `${e.email} (${isNum(e.spent) ? money(e.spent, e.currency || ccy) : t('Unknown')})`).join(', ') })));
  }
  return parts.length ? banner({ tone: p.serviceAccounts === 'exempt' ? 'info' : 'warning', title: t('Service accounts and this cap'), text: h('div', null, parts) }) : null;
}

/** Hierarchical Project Drill-Down Modal: By model, By group (expandable to members), By user. */
function openProjectDrilldownModal(ctx, p, capCcy, s, activeRange = null, singleProject = false, spentCcy = null) {
  const capCur = String(capCcy || 'USD').toUpperCase();
  const spentCur = String(spentCcy || (p && p.spentCurrency) || capCur).toUpperCase();
  const breakdownCur = String((p && p.breakdownCurrency) || spentCur).toUpperCase();
  const { topModels, groups, users } = resolveProjectDrilldown(p, s, singleProject);
  const pct = p.hasCap && isNum(p.amount) && isNum(p.utilizationPct) ? p.utilizationPct : null;
  const isPaused = p.paused || p.state === 'paused';
  const isProv = p.state === 'provisioning';
  const tone = isProv ? 'info' : (isPaused || (isNum(pct) && pct >= 100) ? 'danger' : (isNum(pct) && pct >= 80 ? 'warn' : (p.hasCap && isNum(pct) ? 'emerald' : 'neutral')));
  const drawerRange = activeRange && activeRange.start && activeRange.end
    ? { start: activeRange.start, end: activeRange.end, key: `custom:${activeRange.start}..${activeRange.end}`, scope: 'antigravity' }
    : capDrawerRange(s && s.policy);

  const totalTokens = isNum(p.tokens) ? p.tokens : topModels.reduce((acc, m) => acc + (m.tokens || 0), 0);
  const totalUserCost = users.reduce((acc, u) => acc + (u.cost || 0), 0);
  const hasDirectSpent = isNum(p.spent) && p.spent > 0;
  const shownSpent = hasDirectSpent ? p.spent : totalUserCost;
  const shownSpentCur = hasDirectSpent ? spentCur : breakdownCur;

  const rangePill = activeRange && activeRange.start && activeRange.end
    ? badge(`${activeRange.start} ~ ${activeRange.end}`, 'info', { size: 'sm' })
    : badge(t('Current month'), 'neutral', { size: 'sm' });

  const summaryHero = h('div', { class: 'ag-drill-hero' },
    agRing(p.hasCap && isNum(pct) ? pct : 0, tone, p.hasCap && isNum(p.amount) && isNum(pct) ? agPctText(pct) : '\u2014', 'sm'),
    h('div', { class: 'ag-drill-summary' },
      h('div', { class: 'ag-drill-stat' },
        h('span', { class: 'ag-drill-stat-label' }, activeRange ? t('Spend in range') : t('Spent this month')),
        h('span', { class: 'ag-drill-stat-val' }, fmt.currency(shownSpent, shownSpentCur)), meteringLine(p)),
      h('div', { class: 'ag-drill-stat' },
        h('span', { class: 'ag-drill-stat-label' }, t('Monthly hard cap')),
        h('span', { class: ['ag-drill-stat-val', p.hasCap ? '' : 'muted'] }, p.hasCap && isNum(p.amount) ? fmt.currency(p.amount, capCur) : t('Uncapped'))),
      h('div', { class: 'ag-drill-stat' },
        h('span', { class: 'ag-drill-stat-label' }, t('Tokens')),
        h('span', { class: 'ag-drill-stat-val' }, totalTokens > 0 ? fmt.compact(totalTokens) : DASH)),
      h('div', { class: 'ag-drill-stat' },
        h('span', { class: 'ag-drill-stat-label' }, t('Breakdown')),
        h('span', { class: 'ag-drill-stat-val' }, t('{m}M · {g}G · {u}U', { m: fmt.int(topModels.length), g: fmt.int(groups.length), u: fmt.int(users.length) })))),
    h('div', { class: 'ag-drill-hero-badges' }, projectCapStatusPill(p), projectCapActionChip(p), rangePill));

  const subHost = h('div', { class: 'ag-drill-body' });
  let subTab = 'models';

  let m = null;
  const openUser = (uid, email) => {
    if (!uid || isAgentIdentity(email)) return;
    if (m) m.close();
    openUserDrawer(uid, { email, range: drawerRange, scope: 'antigravity', onChanged: () => ctx.rerender() });
  };

  const renderModelsTab = () => {
    const bars = drillModelBarsList(topModels, breakdownCur, {
      emptyTitle: t('No model usage recorded in this project'),
      emptyBody: t('Model costs appear once users run Antigravity or AI API calls in this project.'),
    });
    mount(subHost, bars);
  };

  const renderGroupsTab = () => {
    if (!groups.length) {
      mount(subHost, emptyState({
        icon: 'users',
        compact: true,
        title: t('No group usage recorded in this project'),
        body: t('Groups appear here when members of an IAM or custom priority group generate usage in this project.'),
      }));
      return;
    }
    const totGrpCost = groups.reduce((acc, g) => acc + (g.spent || 0), 0);
    const list = h('div', { class: 'ag-drill-groups' }, groups.map((g, idx) => {
      const gUsers = Array.isArray(g.users) ? g.users : [];
      const share = totGrpCost > 0 ? (g.spent || 0) / totGrpCost : null;
      const detailsEl = h('details', { class: 'ag-drill-group', open: (idx === 0 && groups.length <= 3) ? true : null },
        h('summary', { class: 'ag-drill-group-head' },
          h('span', { class: 'ag-drill-group-ico', 'aria-hidden': 'true' }, icon('users', { size: 14 })),
          h('div', { class: 'ag-drill-group-title' },
            h('span', { class: 'fw-600' }, g.groupName),
            h('span', { class: 'cell-sub' }, t('{n} active members', { n: fmt.int(g.memberCount || gUsers.length) }))),
          h('div', { class: 'ag-drill-group-metrics' },
            share !== null ? h('span', { class: 'ag-drill-share' }, fmt.pct(share, 1)) : null,
            g.tokens > 0 ? h('span', { class: 'cell-sub tabular' }, t('{n} tokens', { n: fmt.compact(g.tokens) })) : null,
            withMetering(h('span', { class: 'fw-600 tabular' }, money(g.spent || 0, breakdownCur)), g),
            h('span', { class: 'ag-drill-chev', 'aria-hidden': 'true' }, icon('chevron-down', { size: 14 })))),
        h('div', { class: 'ag-drill-group-body' },
          gUsers.length ? h('div', { class: 'ag-drill-member-list' }, gUsers.map((gu) => h('button', {
            type: 'button',
            class: 'ag-drill-member-row',
            onclick: () => openUser(gu.uid, gu.email),
          },
          h('div', { class: 'ag-drill-member-left' },
            identityCell(gu, null, { compact: true }),
            gu.models && gu.models.length ? compactModelPills(gu.models, breakdownCur, 3) : null),
          h('div', { class: 'ag-drill-member-right' },
            gu.tokens > 0 ? h('span', { class: 'cell-sub tabular' }, fmt.compact(gu.tokens)) : null,
            withMetering(h('span', { class: 'fw-600 tabular' }, money(gu.spent || 0, breakdownCur)), gu)))))
            : h('p', { class: 'muted' }, t('No active member details available for this group.'))));
      return detailsEl;
    }));
    mount(subHost, list);
  };

  const renderUsersTab = () => {
    if (!users.length) {
      mount(subHost, unmeteredNote(p), noIdentityNote(p, breakdownCur), emptyState({
        icon: 'user',
        compact: true,
        title: t('No user activity recorded in this project'),
      }));
      return;
    }
    const totCost = users.reduce((acc, u) => acc + (u.cost || 0), 0);
    mount(subHost, unmeteredNote(p), noIdentityNote(p, breakdownCur), dataTable({
      columns: [
        {
          key: 'email', label: t('User'),
          render: (u) => identityCell(u, u.groups && u.groups.length ? u.groups.join(', ') : null, { compact: true }),
          value: (u) => u.email || '',
        },
        {
          key: 'models', label: t('Models & cost'), sortable: false,
          render: (u) => (u.models && u.models.length ? modelCostCell(u.models, breakdownCur) : h('span', { class: 'text-muted' }, DASH)),
          csv: (u) => (u.models || []).map((x) => `${x.model}:${isNum(x.cost) ? x.cost : x.tokens}`).join('|'),
        },
        {
          key: 'tokens', label: t('Tokens'), align: 'num',
          render: (u) => h('div', { class: 'cell-stack' },
            h('span', { class: 'fw-600 tabular' }, u.tokens > 0 ? fmt.compact(u.tokens) : DASH),
            u.requests > 0 ? h('span', { class: 'cell-sub' }, t('{n} requests', { n: fmt.int(u.requests) })) : null),
          value: (u) => u.tokens || 0,
        },
        {
          key: 'cost', label: t('Estimated cost'), align: 'num',
          render: (u) => withMetering(h('span', { class: 'fw-600 tabular' }, money(u.cost || 0, breakdownCur)), u),
          value: (u) => u.cost || 0,
        },
        ...meteringColumns(users, { exportOnly: true }),
        {
          key: 'share', label: t('Cost share'), align: 'num',
          render: (u) => costShareCell(totCost > 0 ? (u.cost || 0) / totCost : null),
          value: (u) => (totCost > 0 ? (u.cost || 0) / totCost : 0),
        },
      ],
      rows: users,
      pageSize: 10,
      searchable: users.length > 6,
      exportName: `antigravity-project-${p.projectId}-users`,
      initialSort: { key: 'cost', dir: 'desc' },
      onRowClick: (u) => openUser(u.uid, u.email),
    }));
  };

  const renderSub = (id) => {
    subTab = id;
    if (id === 'models') renderModelsTab();
    else if (id === 'groups') renderGroupsTab();
    else renderUsersTab();
  };

  const drillTabs = tabs([
    { id: 'models', label: t('By model'), count: topModels.length },
    { id: 'groups', label: t('By group'), count: groups.length },
    { id: 'users', label: t('By user'), count: users.length },
  ], subTab, renderSub);
  renderSub('models');

  m = openModal({
    title: t('Project details: {id}', { id: p.projectId }),
    subtitle: p.role === 'hub' ? t('Hub project · model, group & user spend breakdown') : t('Spoke project · model, group & user spend breakdown'),
    wide: true,
    body: (el) => append(el, [
      summaryHero,
      h('p', { class: 'cell-sub' }, t('The project cap counts all usage of {services} in this project this month. A personal cap counts one identity over its own period, and only the services of the cap policy ({personal}). The two amounts can differ.', {
        services: p.services.length ? p.services.map(shortServiceName).join(', ') : t('every AI service'), personal: serviceNames(((s && s.policy) || {}).meteredServices || ['antigravity']),
      })),
      projectAccountsNote(p, spentCur, users), drillTabs, subHost]),
    footer: (el) => append(el, [button({ label: t('Close'), variant: 'primary', onClick: () => m.close() })]),
  });
}

/** "Notify only" chip of a project cap that only alerts (action notify) instead of pausing the project. */
function projectCapActionChip(p) {
  if (!p || !p.hasCap || p.action !== 'notify') return null;
  return badge(t('Notify only'), 'info', { size: 'sm', title: t('This cap sends alerts only; the project is not paused when it is reached.') });
}

function projectCapStatusPill(p) {
  if (p.releasing) {
    return h('span', { class: ['ag-status-pill', 'provisioning'], title: t('The cap is lifted for this period; access resumes within about a minute.') },
      h('span', { class: 'ag-pulse-dot', 'aria-hidden': 'true' }),
      t('Lift being applied'));
  }
  if (p.lifted) {
    return h('span', { class: ['ag-status-pill', 'active'], title: t('The cap is lifted until the next period starts.') }, t('Lifted this period'));
  }
  if (p.paused || p.state === 'paused') {
    return h('span', { class: ['ag-status-pill', 'paused'] },
      h('span', { class: 'ag-pulse-dot', 'aria-hidden': 'true' }),
      t('Blocked'));
  }
  if (p.state === 'provisioning') {
    return h('span', { class: ['ag-status-pill', 'provisioning'] },
      h('span', { class: 'ag-pulse-dot', 'aria-hidden': 'true' }),
      t('Provisioning'));
  }
  if (p.state === 'warning' || (p.hasCap && p.utilizationPct >= 80)) {
    return h('span', { class: ['ag-status-pill', 'warning'] }, t('Warning 80%+'));
  }
  if (p.hasCap || p.state === 'active') {
    return h('span', { class: ['ag-status-pill', 'active'] }, t('Healthy'));
  }
  return h('span', { class: ['ag-status-pill', 'uncapped'] }, t('No cap set'));
}

function shortServiceName(svc) {
  const key = normalizeProjectCapService(svc);
  if (PROJECT_CAP_SERVICE_META[key]) return PROJECT_CAP_SERVICE_META[key].label;
  return String(svc || '').replace(/\.googleapis\.com$/i, '');
}

function projectCapServiceTooltip(svc) {
  const key = normalizeProjectCapService(svc);
  const meta = PROJECT_CAP_SERVICE_META[key];
  return meta ? `${meta.label} (${meta.api})` : String(svc || '');
}

function projectCapsTabSection(ctx, s) {
  const admin = isAdmin();
  const fallbackCcy = ccyOf(s && s.policy);
  const root = h('div', { class: 'stack-lg' });
  const contentHost = h('div', { class: 'stack-lg' });

  const endInit = today();
  const startInit = addDays(endInit, -29);
  const projRangeState = { mode: 'current', start: startInit, end: endInit };

  const projDateBar = createDateRangeControls({
    start: projRangeState.start,
    end: projRangeState.end,
    onApply: (sVal, eVal) => {
      projRangeState.mode = 'custom';
      projRangeState.start = sVal;
      projRangeState.end = eVal;
      fetchProjects();
    },
  });
  projDateBar.hidden = true;

  const projRangeSeg = segmented([
    { value: 'current', label: t('This month') },
    { value: '30d', label: t('Last 30 days') },
    { value: 'custom', label: t('Custom date range') },
  ], projRangeState.mode, (v) => {
    projRangeState.mode = v;
    projDateBar.hidden = v !== 'custom';
    if (v === 'custom') {
      const vals = projDateBar.getValues();
      projRangeState.start = vals.start || projRangeState.start;
      projRangeState.end = vals.end || projRangeState.end;
      fetchProjects();
      setTimeout(() => projDateBar.focusStart(), 30);
    } else {
      fetchProjects();
    }
  }, { label: t('Period') });

  const refreshBtn = button({
    label: t('Refresh'),
    icon: 'refresh',
    size: 'sm',
    variant: 'ghost',
    onClick: () => fetchProjects(),
  });
  const addCapBtn = admin ? button({
    label: t('Set project cap'),
    icon: 'plus',
    size: 'sm',
    variant: 'primary',
    onClick: () => openProjectCapModal(ctx, null, fallbackCcy, () => fetchProjects(), capOptions),
  }) : null;
  let capOptions = {};

  const rangeToolbar = h('div', { class: 'ag-proj-toolbar' },
    h('div', { class: 'row wrap' }, projRangeSeg, projDateBar),
    h('span', { class: 'cell-sub' }, t('Click any project card to drill down into models, groups & users.')));

  root.append(agHowItWorks({
    iconName: 'shield',
    title: t('Project hard caps'),
    text: t('When the counted AI spend of a project exceeds the monthly hard cap, IAM Deny v2 pauses its AI APIs automatically. Calls without a token count are not included. Set caps, lift pauses, or drill down by model, group and user.'),
    steps: [
      t('Spend is metered per project from logs \u00d7 official SKU prices'),
      t('Compared against the monthly hard cap every few minutes'),
      t('Over the cap: AI services are paused with IAM Deny v2'),
      t('Lift instantly here, or it restores at the next month'),
    ],
    actions: [refreshBtn, addCapBtn],
  }), rangeToolbar, contentHost);

  const activeRangeObj = () => {
    if (projRangeState.mode === '30d') {
      const e = today();
      return { start: addDays(e, -29), end: e };
    }
    if (projRangeState.mode === 'custom' && projRangeState.start && projRangeState.end) {
      return { start: projRangeState.start, end: projRangeState.end };
    }
    return null;
  };

  const renderData = (res) => {
    const d = (res && res.data) || {};
    const ccy = d.currency || fallbackCcy || 'USD';
    const notice = warningsNotice(res && res.meta && res.meta.warnings);
    const items = (Array.isArray(d.projects) ? d.projects : []).map((x) => normalizeProjectCapItem(x, ccy)).filter((x) => x.projectId);
    capOptions = { accountChoice: Boolean(d.accountChoice), accountsTracked: d.accountsTracked !== false, projects: items };
    const sum = d.summary && typeof d.summary === 'object' ? d.summary : {};
    const activeRng = activeRangeObj();
    const totalCount = isNum(sum.total) ? sum.total : items.length;
    const cappedCount = isNum(sum.capped) ? sum.capped : items.filter((x) => x.hasCap).length;
    const pausedCount = isNum(sum.paused) ? sum.paused : items.filter((x) => x.paused || x.state === 'paused').length;
    const multiCcy = Boolean(sum.multiCurrency);
    const fxConv = Boolean(sum.fxConverted);
    const byCcy = sum.totalsByCurrency && typeof sum.totalsByCurrency === 'object' ? sum.totalsByCurrency : null;
    const mixedUnconverted = multiCcy && !fxConv;
    const totalBudget = isNum(sum.totalBudget) ? sum.totalBudget
      : (mixedUnconverted ? null : items.reduce((acc, x) => acc + (x.hasCap && isNum(x.amount) ? x.amount : 0), 0));
    const totalSpent = isNum(sum.totalSpent) ? sum.totalSpent
      : (mixedUnconverted ? null : items.reduce((acc, x) => acc + (isNum(x.spent) ? x.spent : 0), 0));
    const cappedSpent = isNum(sum.cappedSpent) ? sum.cappedSpent
      : (mixedUnconverted ? null : items.reduce((acc, x) => acc + (x.hasCap && isNum(x.spent) ? x.spent : 0), 0));
    const budgetPct = !mixedUnconverted && isNum(totalBudget) && totalBudget > 0 && isNum(cappedSpent)
      ? (cappedSpent / totalBudget) * 100 : null;
    const budgetTone = budgetPct === null ? 'neutral' : (budgetPct >= 100 ? 'danger' : (budgetPct >= 80 ? 'warn' : 'emerald'));

    let budgetKpiVal;
    let budgetKpiSub;
    if (mixedUnconverted && byCcy) {
      const entries = Object.entries(byCcy).sort(([a], [b]) => (a === ccy ? -1 : (b === ccy ? 1 : a.localeCompare(b))));
      const spentParts = entries
        .filter(([, v]) => v && isNum(v.spent) && (v.spent > 0 || (isNum(v.capped) && v.capped > 0)))
        .map(([k, v]) => fmt.currency(v.spent, k));
      const budgetParts = entries
        .filter(([, v]) => v && isNum(v.budget) && v.budget > 0)
        .map(([k, v]) => fmt.currency(v.budget, k));
      budgetKpiVal = isNum(totalSpent) ? fmt.currency(totalSpent, ccy) : (spentParts.join(' \u00b7 ') || DASH);
      budgetKpiSub = activeRng
        ? `${activeRng.start} ~ ${activeRng.end}`
        : (budgetParts.length
          ? t('Multi-currency caps: {caps}', { caps: budgetParts.join(' + ') })
          : t('Multi-currency workspace (FX rate unavailable)'));
    } else {
      const shownBudget = isNum(totalBudget) ? totalBudget : 0;
      const shownSpent = isNum(totalSpent) ? totalSpent : 0;
      const shownCappedSpent = isNum(cappedSpent) ? cappedSpent : 0;
      budgetKpiVal = fmt.currency(shownBudget > 0 && !activeRng ? shownCappedSpent : shownSpent, ccy);
      if (activeRng) {
        budgetKpiSub = `${activeRng.start} ~ ${activeRng.end}`;
      } else if (shownBudget > 0) {
        const baseSub = t('of {cap} hard cap \u00b7 all projects {total}', {
          cap: fmt.currency(shownBudget, ccy), total: fmt.currency(shownSpent, ccy),
        });
        budgetKpiSub = fxConv ? `${baseSub} \u00b7 ${t('FX converted to {currency}', { currency: ccy })}` : baseSub;
      } else {
        budgetKpiSub = t('No monthly hard cap budget set');
      }
    }

    const kpis = h('div', { class: 'ag-kpi-grid' },
      agKpi({
        index: 0, iconName: 'layers', tone: 'info',
        label: t('Total projects'), value: fmt.int(totalCount),
        sub: d.hubProject ? t('Hub: {id}', { id: d.hubProject }) : t('Managed workspace projects'),
      }),
      agKpi({
        index: 1, iconName: 'shield', tone: 'cyan',
        label: t('Caps configured'), value: fmt.int(cappedCount),
        sub: t('{n} without hard cap', { n: fmt.int(Math.max(0, totalCount - cappedCount)) }),
      }),
      agKpi({
        index: 2, iconName: 'lock', tone: pausedCount > 0 ? 'danger' : 'emerald',
        label: t('Paused / blocked'), value: fmt.int(pausedCount),
        sub: pausedCount > 0 ? t('IAM Deny v2 active') : t('All projects operating normally'),
      }),
      agKpi({
        index: 3, iconName: 'dollar', tone: budgetTone === 'neutral' ? 'violet' : budgetTone,
        label: activeRng ? t('Spend in selected range') : t('Monthly spend vs budget'),
        value: budgetKpiVal,
        sub: budgetKpiSub,
        extra: !activeRng && budgetPct !== null ? agRing(budgetPct, budgetTone, agPctText(budgetPct), 'sm') : null,
      }));

    let gridEl;
    if (d.adminOnly && !items.length) {
      gridEl = emptyState({
        icon: 'lock',
        compact: true,
        title: t('Only administrators see the project spend caps.'),
      });
    } else if (!items.length) {
      gridEl = h('div', { class: 'ag-empty-hero' },
        h('span', { class: 'ag-empty-icon', 'aria-hidden': 'true' }, icon('shield', { size: 26 })),
        h('span', { class: 'ag-empty-title' }, t('No managed projects returned by Caps API')),
        h('span', { class: 'ag-empty-sub' }, t('Connect projects to the Caps API or set a monthly project hard cap directly using the button above.')),
        admin ? button({
          label: t('Set project cap'), icon: 'plus', size: 'sm', variant: 'primary',
          onClick: () => openProjectCapModal(ctx, null, ccy, () => fetchProjects(), capOptions),
        }) : null);
    } else {
      const singleProject = items.length === 1;
      const order = { paused: 0, provisioning: 1, warning: 2, active: 3, uncapped: 4 };
      const sorted = [...items].sort((a, b) => (((a.state in order) ? order[a.state] : 5) - ((b.state in order) ? order[b.state] : 5)) || ((isNum(b.utilizationPct) ? b.utilizationPct : -1) - (isNum(a.utilizationPct) ? a.utilizationPct : -1)));
      gridEl = h('div', { class: 'ag-pcard-grid' }, sorted.map((p, i) => {
        const pCcy = String(p.currency || ccy).toUpperCase();
        const pSpentCcy = String(p.spentCurrency || pCcy).toUpperCase();
        const pBreakdownCcy = String(p.breakdownCurrency || pSpentCcy).toUpperCase();
        const isPaused = p.paused || p.state === 'paused';
        const isProv = p.state === 'provisioning';
        const pct = p.hasCap && isNum(p.amount) && isNum(p.utilizationPct) ? p.utilizationPct : null;
        const tone = isProv ? 'info' : (isPaused || (isNum(pct) && pct >= 100) ? 'danger' : (isNum(pct) && pct >= 80 ? 'warn' : (p.hasCap && isNum(pct) ? 'emerald' : 'neutral')));
        const spentInCapCcy = pCcy === pSpentCcy ? p.spent : (isNum(p.spentInCapCurrency) ? p.spentInCapCurrency : null);
        const remaining = p.hasCap && isNum(p.amount) && isNum(spentInCapCcy) ? Math.max(0, p.amount - spentInCapCcy) : null;
        const drill = resolveProjectDrilldown(p, s, singleProject);
        const openDetails = () => openProjectDrilldownModal(ctx, p, pCcy, s, activeRng, singleProject, pSpentCcy);

        const fill = h('span', { class: ['ag-bar-fill', `tone-${tone}`, isProv ? 'is-prov' : ''] });
        fill.style.setProperty('--w', `${isProv ? 100 : (isNum(pct) ? Math.max(0, Math.min(100, pct)) : 0)}%`);

        const actions = [
          button({
            label: t('View details'),
            icon: 'bar-chart',
            size: 'xs',
            variant: 'secondary',
            onClick: openDetails,
          }),
        ];
        if (admin) {
          if (isPaused) {
            actions.push(button({
              label: t('Lift block'), icon: 'unlock', size: 'xs', variant: 'primary',
              onClick: () => confirmLiftProjectCap(p, () => fetchProjects()),
            }));
          }
          actions.push(button({
            label: p.hasCap ? t('Edit cap') : t('Set cap'), icon: p.hasCap ? 'edit' : 'plus', size: 'xs',
            variant: p.hasCap || isPaused ? 'ghost' : 'primary',
            onClick: () => openProjectCapModal(ctx, p, pCcy, () => fetchProjects(), capOptions),
          }));
          if (p.hasCap) {
            actions.push(button({
              label: t('Delete cap'), icon: 'trash', size: 'xs', variant: 'ghost',
              onClick: () => confirmDeleteProjectCap(p, () => fetchProjects()),
            }));
          }
        }

        const headEl = h('div', {
          class: ['ag-pcard-head', 'is-clickable'],
          role: 'button',
          tabindex: 0,
          title: t('Click to view models, groups & users in {id}', { id: p.projectId }),
          onclick: openDetails,
        },
        h('span', { class: 'ag-pcard-avatar', 'aria-hidden': 'true' }, icon(p.role === 'hub' ? 'server' : 'box', { size: 16 })),
        h('div', { class: 'ag-pcard-title' },
          h('span', { class: 'ag-pcard-id', title: p.projectId }, p.projectId),
          h('div', { class: 'row wrap' },
            h('span', { class: ['ag-role-chip', p.role] }, p.role === 'hub' ? t('Hub') : t('Spoke')),
            projectCapActionChip(p),
            (drill.topModels.length || drill.users.length) ? h('span', { class: 'ag-pcard-counts' },
              t('{m} models · {u} users', { m: fmt.int(drill.topModels.length), u: fmt.int(drill.users.length) })) : null)),
        projectCapStatusPill(p));
        headEl.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openDetails(); }
        });

        const topModelsRow = drill.topModels.length
          ? h('div', { class: 'ag-pcard-models' },
            h('span', { class: 'ag-pcard-models-label' }, icon('cpu', { size: 11 }), t('Top models')),
            compactModelPills(drill.topModels, pBreakdownCcy, 3))
          : null;

        const card$ = h('article', { class: ['ag-pcard', `state-${p.state}`, `tone-${tone}`] },
          h('span', { class: 'ag-pcard-beam', 'aria-hidden': 'true' }),
          headEl,
          h('div', { class: 'ag-pcard-body' },
            agRing(p.hasCap && isNum(pct) ? pct : 0, tone, p.hasCap && isNum(p.amount) && isNum(pct) ? agPctText(pct) : '\u2014', 'md'),
            h('div', { class: 'ag-pcard-stats' },
              h('div', { class: 'ag-pcard-stat' },
                h('span', { class: 'ag-pcard-stat-label' }, activeRng ? t('Spend in range') : t('Spent this month')),
                h('span', { class: 'ag-pcard-stat-val' }, fmt.currency(p.spent, pSpentCcy))),
              h('div', { class: 'ag-pcard-stat' },
                h('span', { class: 'ag-pcard-stat-label' }, p.hasCap ? t('Monthly hard cap') : t('Hard cap')),
                h('span', { class: ['ag-pcard-stat-val', p.hasCap ? '' : 'muted'] }, p.hasCap && isNum(p.amount) ? fmt.currency(p.amount, pCcy) : t('Uncapped'))),
              remaining !== null ? h('div', { class: 'ag-pcard-stat' },
                h('span', { class: 'ag-pcard-stat-label' }, t('Remaining')),
                h('span', { class: ['ag-pcard-stat-val', tone === 'danger' ? 'danger' : ''] }, fmt.currency(remaining, pCcy))) : null)),
          h('div', {
            class: 'ag-bar',
            role: 'progressbar',
            'aria-valuemin': 0,
            'aria-valuemax': 100,
            'aria-valuenow': Math.round(Math.max(0, Math.min(100, pct))),
            'aria-label': p.projectId,
          }, fill, p.hasCap ? h('span', { class: 'ag-bar-tick', title: t('80% warning threshold') }) : null),
          topModelsRow,
          h('div', { class: 'ag-pcard-services' },
            ...(p.services.length
              ? p.services.map((svc) => h('span', { class: 'ag-chip', title: projectCapServiceTooltip(svc) }, shortServiceName(svc)))
              : [h('span', { class: 'ag-chip soft' }, icon('shield', { size: 10 }), t('All AI services protected'))])),
          h('div', { class: 'ag-pcard-foot' },
            h('span', { class: 'ag-pcard-updated' }, icon('clock', { size: 11 }),
              p.updatedAt ? t('Updated {when}', { when: fmt.relative(p.updatedAt) }) : t('Monthly hard cap')),
            actions.length ? h('div', { class: 'ag-pcard-actions' }, ...actions) : null));
        card$.style.setProperty('--i', String(i));
        return card$;
      }));
    }

    mount(contentHost, notice, kpis, gridEl);
  };

  const nextSignal = createScopedReloadSignal(ctx.signal);
  const fetchProjects = () => {
    const rng = activeRangeObj();
    const params = rng ? { start: rng.start, end: rng.end } : null;
    const signal = nextSignal();
    load(contentHost, () => api.get('/api/v1/governance/antigravity/project-caps', params, { signal }), renderData, {
      skeletonKind: 'cards',
      signal,
    });
  };

  fetchProjects();
  return root;
}

function openProjectCapModal(ctx, proj, defaultCcy, onDone, { accountChoice = false, accountsTracked = true, projects = [] } = {}) {
  if (!requireAdmin(proj && proj.hasCap ? t('Edit project hard cap') : t('Set project hard cap'))) return;
  const isEdit = Boolean(proj && proj.projectId);
  const ccyInit = (proj && proj.currency) || defaultCcy || 'USD';
  let currency = ccyInit;
  const known = knownWorkspaceProjects();
  const listId = `ag-pcap-list-${Date.now()}`;
  const datalist = h('datalist', { id: listId }, known.map((pid) => h('option', { value: pid })));

  const projIn = textInput({
    value: isEdit ? proj.projectId : (known[0] || ''),
    mono: true,
    placeholder: 'my-gcp-project-id',
    attrs: {
      list: listId,
      readonly: isEdit ? true : null,
      autocomplete: 'off',
      spellcheck: 'false',
    },
  });
  const amtIn = textInput({
    value: proj && isNum(proj.amount) ? String(proj.amount) : '',
    type: 'number',
    placeholder: '100',
    attrs: { min: 0.01, step: 'any' },
  });
  const ccyUpper = String(currency || 'USD').trim().toUpperCase();
  currency = ccyUpper;
  const currencyChoices = currencyCodes(ccyUpper);
  const ccySel = selectInput(
    currencyChoices.map((c) => ({ value: c, label: c })),
    currency,
    (v) => { currency = v; },
    { 'aria-label': t('Currency') },
  );

  const rawProjSvcs = (proj && Array.isArray(proj.services) && proj.services.length)
    ? proj.services.map(normalizeProjectCapService).filter((k) => DEFAULT_PROJECT_CAP_SERVICES.includes(k))
    : [];
  const initialSvcs = new Set(rawProjSvcs.length ? rawProjSvcs : DEFAULT_PROJECT_CAP_SERVICES);
  const svcBoxes = new Map();
  const svcGrid = h('div', { class: 'ag-model-picker' }, DEFAULT_PROJECT_CAP_SERVICES.map((svc) => {
    const meta = PROJECT_CAP_SERVICE_META[svc] || { label: svc, api: '' };
    const cb = h('input', { type: 'checkbox', class: 'agy-row-check', checked: initialSvcs.has(svc) ? true : null });
    svcBoxes.set(svc, cb);
    return h('label', { class: 'ag-model-opt' },
      h('span', { class: 'ag-model-opt-left' }, cb, h('span', { class: 'fw-600' }, meta.label)),
      meta.api ? h('span', { class: 'cell-sub cell-mono' }, meta.api) : null);
  }));

  // The administrator decides whether applications stop too; nothing is preselected for a new cap.
  let accounts = (proj && proj.hasCap && proj.serviceAccounts) || null;
  const accountsHost = h('div', { class: 'cell-sub' });
  const syncAccounts = () => {
    const hit = projects.find((x) => x.projectId === projIn.value.trim()) || (isEdit ? proj : null);
    const list = stoppedByCap(hit && hit.users, accounts, (hit && hit.exemptIdentities) || []);
    accountsHost.textContent = list.length
      ? t('Service accounts and agents that used this project this month and would stop: {list}', { list: list.join(', ') })
      : (accounts === 'exempt' ? '' : !accountsTracked ? t('It is not known which service accounts use this project, because the Caps API does not track them. All of them would stop.') : t('No service account used this project this month, as far as the logs show.'));
  };
  const accountName = `ag-pcap-sa-${Date.now()}`;
  const accountRadios = [['exempt', t('Keep service accounts running'), t('Only people stop. Your service accounts and agents keep running and spending. Not tested: service accounts from outside your organization, and agents of another project. They may stop.')],
    ['block', t('Stop service accounts too'), t('Applications and agents that use a service account or an agent identity stop as well. Agents on Agent Engine with default settings keep running.')]].map(([value, label, desc]) => {
    const radio = h('input', { type: 'radio', name: accountName, value, checked: accounts === value ? true : null });
    radio.addEventListener('change', () => { if (radio.checked) { accounts = value; syncAccounts(); } });
    return h('label', { class: 'wb-pick' }, radio, h('span', { class: 'wb-pick-text' }, h('span', { class: 'wb-pick-name' }, label), h('span', { class: 'wb-pick-what' }, desc)));
  });
  projIn.addEventListener('input', syncAccounts);
  syncAccounts();

  const err = h('div', { class: 'field-error', role: 'alert' });
  const saveBtn = button({ label: t('Save hard cap'), variant: 'primary' });

  const m = openModal({
    title: isEdit ? t('Project hard cap: {id}', { id: proj.projectId }) : t('Set project hard cap'),
    subtitle: t('When the counted AI spend of this project in a month exceeds the hard cap, IAM Deny v2 pauses AI API usage until reset or lifted.'),
    body: (el) => append(el, [
      field({ label: t('Project ID'), control: projIn }),
      datalist,
      h('div', { class: 'field-row' },
        field({ label: t('Monthly hard cap'), control: amtIn }),
        field({ label: t('Currency'), control: ccySel })),
      field({ label: t('Protected AI services'), control: svcGrid, help: t('Select the AI APIs blocked if this project hits its monthly hard cap.') }),
      accountChoice ? field({ label: t('Service accounts when the cap is reached'), control: h('div', { class: 'stack-sm' }, h('div', { class: 'wb-pick-list', role: 'radiogroup', 'aria-label': t('Service accounts when the cap is reached') }, accountRadios), accountsHost) }) : null,
      err,
    ]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), saveBtn]),
  });

  saveBtn.addEventListener('click', async () => {
    err.textContent = '';
    projIn.removeAttribute('aria-invalid');
    amtIn.removeAttribute('aria-invalid');
    const projectId = projIn.value.trim();
    const amount = Number(amtIn.value);
    if (!projectId) {
      projIn.setAttribute('aria-invalid', 'true');
      err.textContent = t('Enter a valid GCP project ID.');
      return;
    }
    if (!Number.isFinite(amount) || amount <= 0) {
      amtIn.setAttribute('aria-invalid', 'true');
      err.textContent = t('Enter a monthly hard cap greater than zero.');
      return;
    }
    const services = [...svcBoxes.entries()].filter(([, cb]) => cb.checked).map(([svc]) => svc);
    if (!services.length) {
      err.textContent = t('Select at least one AI service to protect.');
      return;
    }
    if (accountChoice && !accounts) {
      err.textContent = t('Choose what happens to service accounts when the cap is reached.');
      return;
    }
    setBusy(saveBtn, true, t('Saving'));
    try {
      const saved = await postConfirmed('/api/v1/governance/antigravity/project-caps', {
        projectId, amount, currency, services, ...(accountChoice ? { serviceAccounts: accounts } : {}),
      });
      if (!saved) { setBusy(saveBtn, false); return; }
      toast({ title: t('Project hard cap saved'), text: `${projectId} \u00b7 ${fmt.currency(amount, currency)}`, tone: 'success' });
      m.close();
      if (onDone) onDone();
    } catch (e) {
      setBusy(saveBtn, false);
      showInlineWriteError(err, e);
    }
  });
}

async function confirmLiftProjectCap(proj, onDone) {
  if (!requireAdmin(t('Lift block'))) return;
  const ok = await confirmDialog({
    title: t('Lift project block: {id}', { id: proj.projectId }),
    message: t('Temporarily lifts IAM Deny v2 for {id} so AI API calls resume immediately until the next settlement cycle.', { id: proj.projectId }),
    confirmLabel: t('Lift block'),
    tone: 'primary',
  });
  if (!ok) return;
  try {
    await postAction('/api/v1/governance/antigravity/project-caps/lift', { projectId: proj.projectId, reason: 'Admin lift from AI Control Plane' });
    toast({ title: t('Project block lifted'), text: proj.projectId, tone: 'success' });
    if (onDone) onDone();
  } catch (err) {
    toast(writeErrorToast(err, t('Lift failed')));
  }
}

async function confirmDeleteProjectCap(proj, onDone) {
  if (!requireAdmin(t('Delete cap'))) return;
  const ok = await confirmDialog({
    title: t('Delete project hard cap: {id}', { id: proj.projectId }),
    message: t('Removes the monthly hard cap for {id}. Project AI spend will no longer trigger an automatic project-wide IAM Deny v2 pause.', { id: proj.projectId }),
    confirmLabel: t('Delete cap'),
    tone: 'danger',
  });
  if (!ok) return;
  try {
    if (!await postConfirmed('/api/v1/governance/antigravity/project-caps/delete', { projectId: proj.projectId })) return;
    toast({ title: t('Project hard cap deleted'), text: proj.projectId, tone: 'success' });
    if (onDone) onDone();
  } catch (err) {
    toast(writeErrorToast(err, t('Delete failed')));
  }
}

