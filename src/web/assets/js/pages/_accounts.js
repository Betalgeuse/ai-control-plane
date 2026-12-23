/**
 * Cap policy saves and service accounts, shared by the Antigravity page, the Settings page and the user drawer.
 *
 * - saveGovernance: every save of the cap policy. The server says who the change would suspend; the administrator sees
 *   that list and confirms it, and the save carries the confirmation. The server refuses a save without it.
 * - postConfirmed: a write that can block a service account. The Caps API answers with what the account is used for,
 *   and the write is sent again only after the administrator confirmed that.
 * - editAccountCap / blockAccount / unblockAccount: the actions of a service account. Its cap alerts by default.
 */
import { h, mount, append } from '../core/dom.js';
import { icon } from '../core/icons.js';
import { t } from '../core/i18n.js';
import { fmt, isNum, DASH } from '../core/format.js';
import { api } from '../core/api.js';
import { store } from '../core/state.js';
import {
  badge, banner, button, confirmDialog, dataTable, field, kv, openModal, requireAdmin, segmented, selectInput, setBusy,
  switchInput, textInput, toast, userCell,
} from '../core/components.js';
import { errorText, isUnknownResult, serverText, writeErrorToast } from '../core/messages.js';

export const SERVICE_LABELS = {
  antigravity: 'Antigravity',
  gemini_platform: 'Gemini Platform',
  gemini_enterprise: 'Gemini Enterprise',
};
export const SERVICE_KEYS = Object.keys(SERVICE_LABELS);
const OPERATION_LABELS = { batch_prediction: 'batch prediction' };   // a permission added to an existing denial
/** Settings key of the switch that turns each service on for caps. */
export const SERVICE_SETTING = {
  antigravity: 'deny_antigravity', gemini_platform: 'deny_agent_platform', gemini_enterprise: 'deny_ge_app',
};

const PREVIEW_PATH = '/api/v1/governance/antigravity/policy-preview';
const EXCEPTIONS_PATH = '/api/v1/governance/antigravity/exceptions';
const SA_RE = /^[^\s:/@]+@[a-z0-9.-]+\.gserviceaccount\.com$/i;

/* Why a policy impact cannot be determined (reason codes of the Caps API); unknown codes are shown as they are. */
const PREVIEW_REASONS = {
  telemetry_empty: 'No usage was recorded in this period yet.',
  telemetry_degraded: 'Some usage logs could not be read.',
  telemetry_truncated: 'The usage logs were cut off before the end.',
  usage_degraded: 'Some usage logs could not be read.',
  usage_truncated: 'The usage logs were cut off before the end.',
  deny_unreadable: 'The current deny policies could not be read.',
  deny_stale: 'The current deny policies could not be read.',
  unpriced_model: 'A model that was used has no price.',
  telemetry_unavailable: 'The usage logs could not be read.',
  telemetry_missing: 'No usage log was found for this service.',
  tokens_unavailable: 'The logs of this service hold no token counts.',
  pricing_unavailable: 'No prices are available.',
  pricing_incomplete: 'A model that was used has no price.',
  deny_state_unreadable: 'The current deny policies could not be read.',
  plan_aborted: 'A safety gate stopped the evaluation.',
};

const PROTECTED_REASONS = {
  console_runtime: 'This dashboard runs as it. Blocking it would stop the dashboard.',
  caps_control_plane: 'The Caps API runs as it. Blocking it would stop the usage caps.',
  google_managed_service_agent: 'A Google-managed service agent. Blocking it would stop a Google Cloud service.',
  registered: 'Registered as protected in the Caps API.',
};

const ON_LIMIT_LABELS = { notify: 'Only alert', review: 'Ask for review', block: 'Block' };
const ON_LIMIT_HELP = {
  notify: 'Sends an alert when the cap is reached. The application keeps running.',
  review: 'Lists the account for an administrator to decide. The application keeps running until then.',
  block: 'Denies the services below when the cap is reached. An application that uses the account stops.',
};

export { ON_LIMIT_LABELS };

export function isAccountEmail(email) {
  return SA_RE.test(String(email || '').trim());
}

export function isAccount(row) {
  return Boolean(row) && (row.principalType ? row.principalType === 'service_account' : isAccountEmail(row.email));
}

/** An agent with its own identity: neither a person nor a service account, so there is no drawer or cap for it. */
export function isAgentIdentity(email) {
  return String(email || '').toLowerCase().startsWith('principal://agents.');
}

/**
 * The accounts and agents in `users` that a project hard cap stops. `mode` is its choice for service accounts, which
 * also covers agent identities. Protected accounts and Google service agents (default Agent Engine agents) never stop.
 */
export function stoppedByCap(users, mode, exempt = []) {
  const spared = new Set(exempt.map((e) => e.email));
  return (users || []).filter((u) => {
    if (spared.has(u.email) || u.protected || mode === 'exempt') return false;
    return isAccount(u) || isAgentIdentity(u.email);
  }).map((u) => u.email);
}

export function serviceNames(list) {
  return (list || []).map((s) => SERVICE_LABELS[s] || (OPERATION_LABELS[s] ? t(OPERATION_LABELS[s]) : s)).join(', ');
}

export function protectedReason(reason) {
  return t(PROTECTED_REASONS[reason] || PROTECTED_REASONS.registered);
}

const UNMETERED_LABELS = { openai_chat: 'OpenAI-compatible chat', predict: 'predict calls such as embeddings', batch: 'batch prediction' };

/** Successful calls that Google Cloud logs without a token count: they are in no amount and no cost cap. */
export function unmeteredText(row) {
  const u = row && row.unmeteredRequests;
  if (!u) return null;
  const kinds = Object.entries(u.byType || {}).map(([k, n]) => `${UNMETERED_LABELS[k] ? t(UNMETERED_LABELS[k]) : k}: ${fmt.int(n)}`).join(', ');
  return t('{n} calls without a token count', { n: fmt.int(u.total) }) + (kinds ? ` (${kinds})` : '');
}

const UNMETERED_HELP = 'Google Cloud logs these calls without a token count, so they are not in the amount and a cost cap does not see them.';

/** Badge for an amount that leaves calls out, and the text that explains it. */
function incompleteBadge(row) {
  const text = unmeteredText(row);
  return text ? h('span', { class: 'badge badge-warning sm', title: `${text}. ${t(UNMETERED_HELP)}`, 'data-testid': 'amount-incomplete' }, t('Amount incomplete')) : null;
}

export function unmeteredNote(row) {
  const text = unmeteredText(row);
  return text ? banner({ tone: 'warning', title: text, text: t(UNMETERED_HELP) }) : null;
}

/** Type and lock badges next to an identity. A person gets one only when their amount leaves calls out. */
export function identityBadges(row) {
  if (row && row.principalType === 'agent_identity') {
    return [badge(t('Agent identity'), 'info', { size: 'sm', title: t('An agent that runs with its own identity. It cannot be capped yet; use the project cap to limit it.') }), incompleteBadge(row)].filter(Boolean);
  }
  if (!isAccount(row)) return [incompleteBadge(row)].filter(Boolean);
  return [
    incompleteBadge(row),
    badge(t('Service account'), 'info', { size: 'sm' }),
    row.protected ? h('span', { class: 'badge badge-neutral sm', title: protectedReason(row.protectedReason), 'data-testid': 'protected-badge' },
      icon('lock', { size: 11 }), t('Protected')) : null,
    row.onLimit && !row.protected ? badge(t(ON_LIMIT_LABELS[row.onLimit] || String(row.onLimit)), row.onLimit === 'block' ? 'warning' : 'neutral', { size: 'sm', title: ON_LIMIT_HELP[row.onLimit] ? t(ON_LIMIT_HELP[row.onLimit]) : null }) : null,
  ].filter(Boolean);
}

export function identityCell(row, sub = null, opts = {}) {
  const badges = identityBadges(row);
  const cell = userCell(row.email, sub, opts);
  return badges.length ? h('div', { class: 'cell-stack' }, cell, h('div', { class: 'row wrap' }, badges)) : cell;
}

/* ------------------------------------------------------------------ policy impact */

function countText(c) {
  const counts = c || {};
  const people = (counts.user || 0) + (counts.workforce || 0);
  const accounts = counts.service_account || 0;
  return t('{p} people and {s} service accounts', { p: fmt.int(people), s: fmt.int(accounts) });
}

function impactTable(rows, { added = false } = {}) {
  return dataTable({
    columns: [
      { key: 'email', label: t('User'), render: (r) => identityCell(r, null, { compact: true }), value: (r) => r.email },
      { key: 'projects', label: t('Projects'), sortable: false, render: (r) => (r.projects.length ? h('span', { class: 'cell-mono', title: r.projects.join(', ') }, r.projects.slice(0, 2).join(', '), r.projects.length > 2 ? ` +${r.projects.length - 2}` : '') : DASH) },
      { key: 'services', label: added ? t('Added services') : t('Services denied'), sortable: false, render: (r) => serviceNames(added ? r.addedServices : r.services) || DASH },
      { key: 'cost', label: t('Cost / cap'), align: 'num', render: (r) => (isNum(r.cost) ? `${fmt.currency(r.cost, r.currency || 'USD')}${isNum(r.limit) ? ` / ${fmt.currency(r.limit, r.currency || 'USD')}` : ''}${r.incomplete ? ` (${t('incomplete')})` : ''}` : DASH), value: (r) => r.cost },
    ],
    rows, pageSize: 6, searchable: rows.length > 6, initialSort: { key: 'cost', dir: 'desc' },
  });
}

/** A reason code of the preview, "code" or "code:service". */
function reasonText(r) {
  const [code, service] = String(r).split(':');
  const known = PREVIEW_REASONS[code];
  if (!known) return serverText(r) || t('The Caps API gave no reason.');
  return service ? `${SERVICE_LABELS[service] || service}: ${t(known)}` : t(known);
}

function reasonList(reasons) {
  return h('ul', { class: 'stack-sm' }, (reasons.length ? reasons : ['']).map((r) => h('li', null, reasonText(r))));
}

/** The body of the impact dialog. Exported so the policy editor test can render it without a server. */
export function impactView(p, intro = null) {
  const c = p.counts || {};
  const suspend = p.wouldSuspend || [];
  const manual = p.enforcementMode === 'manual';
  const parts = [intro ? h('p', { class: 'muted' }, intro) : null];
  (p.blockers || []).forEach((b) => parts.push(banner({ tone: 'danger', title: t('This change cannot be saved now'), text: serverText(b.message) })));
  if (p.determinate === false) {
    parts.push(banner({ tone: 'warning', title: t('The impact cannot be determined'), text: h('div', null, h('p', null, t('This does not mean that nobody is affected.')), reasonList(p.reasons || [])) }));
  }
  const n = Object.values(c.suspend || {}).reduce((a, b) => a + b, 0);
  if (n) {
    parts.push(banner({
      tone: 'warning',
      title: manual ? t('Over the cap after this change: {who}', { who: countText(c.suspend) }) : t('Suspended at the next run: {who}', { who: countText(c.suspend) }),
      text: manual ? t('Manual review is on, so they wait in the review queue. Caps set to Block still suspend automatically.') : t('An application that uses a listed service account stops working.'),
    }), impactTable(suspend));
  } else if (p.determinate && !(p.blockProjects || []).length && !(p.wouldExtend || []).length && !(p.pending || []).length) {
    parts.push(banner({ tone: 'success', text: t('Nobody would be suspended with the usage so far. Usage after this change can still reach a cap.') }));
  }
  if ((p.wouldExtend || []).length) {
    parts.push(h('h4', null, t('Already suspended, now also denied')), impactTable(p.wouldExtend, { added: true }));
  }
  if ((p.pending || []).length) {
    parts.push(h('h4', null, t('Held back now, a later run can suspend them')), impactTable(p.pending));
  }
  const tripped = (p.blockProjects || []).filter((x) => !x.enforced);
  if (tripped.length) {
    parts.push(banner({ tone: 'danger', title: t('Project hard caps this change would trip'), text: t('Everyone in these projects would be stopped: {list}', { list: tripped.map((x) => x.project).join(', ') }) }));
  }
  (p.blockProjects || []).filter((x) => x.enforced).forEach((x) => parts.push(banner({
    tone: 'danger', title: t('{project} is stopped already, and this stops more', { project: x.project }),
    text: h('div', null, [
      x.addedServices.length ? t('Services added: {list}', { list: serviceNames(x.addedServices) }) : null,
      x.stopsServiceAccounts ? t('Service accounts that kept running would stop.') : null,
      x.removedExceptions.length ? t('No longer left out: {list}', { list: x.removedExceptions.join(', ') }) : null,
    ].filter(Boolean).map((line) => h('p', null, line))),
  })));
  const restored = Object.values(c.restore || {}).reduce((a, b) => a + b, 0);
  if (restored) parts.push(h('p', { class: 'muted' }, t('Access returns to {who}.', { who: countText(c.restore) })));
  if (c.protectedSkipped) parts.push(h('p', { class: 'muted' }, t('{n} protected service accounts are over the cap and stay unaffected.', { n: fmt.int(c.protectedSkipped) })));
  if ([...suspend, ...(p.wouldExtend || []), ...(p.pending || [])].some((r) => r.incomplete)) {
    parts.push(h('p', { class: 'text-warning' }, t('Amounts marked "incomplete" leave out calls that Google Cloud logs without a token count, so the real cost is higher.')));
  }
  if ((p.amountIncomplete || []).length) {
    parts.push(h('p', { class: 'text-warning' }, t('Not counted as safe: {list}. Part of what they used has no token count, so they may be over the cap without it showing.', { list: p.amountIncomplete.map((r) => r.email).join(', ') })));
  }
  if (p.confirmation) parts.push(h('h4', null, t('Service accounts this rule can block')), accountFacts(p.confirmation));
  if (p.truncated) parts.push(h('p', { class: 'muted' }, t('The lists are shortened. The numbers above are complete.')));
  if (p.futureAccounts) parts.push(banner({ tone: 'warning', title: t('Service accounts'), text: t('Default caps will also block service accounts, including ones that appear later.') }));
  return h('div', { class: 'stack' }, parts.filter(Boolean));
}

/** Whether the listed impact includes service accounts, so confirming it takes more than one click. */
export function blocksAccounts(p) {
  if (!p || typeof p !== 'object') return false;
  const n = (rows) => (rows || []).some(isAccount);
  return Boolean(p.futureAccounts) || Boolean(p.confirmation) || ((p.counts && p.counts.suspend) || {}).service_account > 0 || n(p.wouldExtend) || n(p.pending);
}

/** Shows the impact and resolves to true when the administrator confirms it. */
function confirmImpact(p, { intro, title }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    const blocked = !p.token;
    const accounts = blocksAccounts(p);
    const save = button({ label: t('Save the change'), variant: 'danger', disabled: accounts });
    const cancel = button({ label: blocked ? t('Close') : t('Cancel') });
    const typed = accounts && !blocked ? textInput({
      placeholder: 'BLOCK', attrs: { 'aria-label': t('Confirmation text'), autocomplete: 'off' },
      onInput: (v) => { save.disabled = String(v || '').trim() !== 'BLOCK'; },
    }) : null;
    const m = openModal({
      title: title || t('Check the impact before you save'),
      subtitle: t('Nothing is saved yet.'),
      wide: true,
      body: (el) => append(el, [impactView(p, intro), typed ? field({ label: t('Type {text} to confirm', { text: 'BLOCK' }), control: typed }) : null]),
      footer: (el) => append(el, blocked ? [cancel] : [cancel, save]),
      onClose: () => finish(false),
    });
    m.dialog.setAttribute('data-testid', 'policy-impact');
    if (typed) setTimeout(() => typed.focus(), 30);
    cancel.addEventListener('click', () => m.close());
    save.addEventListener('click', () => { finish(true); m.close(); });
  });
}

/**
 * Saves governance settings (or resets `reset`, a list of keys). Resolves to the response, or to null when the
 * administrator cancelled. `plainConfirm` runs instead of the impact dialog when no preview is needed (a change that
 * can only loosen, or a Caps API older than 1.9.0). Deduplicates concurrent calls so a double click never sends two
 * previews or opens two modals.
 */
export function saveGovernance(values, opts = {}) {
  const { reset = null } = opts;
  const change = reset ? { reset: true, keys: reset } : { values };
  const path = reset ? '/api/v1/settings/reset' : '/api/v1/settings';
  const key = `gov:${path} ${JSON.stringify(change)}`;
  if (!waiting.has(key)) waiting.set(key, runSaveGovernance(values, opts, path, change).finally(() => waiting.delete(key)));
  return waiting.get(key);
}

async function runSaveGovernance(values, { reset = null, plainConfirm = null, intro = null, title = null } = {}, path, change) {
  const body = reset ? { section: 'governance', keys: reset } : { section: 'governance', values };
  const inherits = values && values.service_account_caps === 'inherit';
  // A second round is needed when the impact changed while the dialog was open; it never saves without a new look.
  for (let round = 0; round < 5; round += 1) {
    const p = capsConfigured() ? ((await patiently(api.post(PREVIEW_PATH, change))).data || {}) : {};
    const impact = { ...p, futureAccounts: Boolean(inherits && (p.riskyFields || []).includes('service_account_caps')) };
    if ((p.blockers || []).length || p.required) {
      const ok = await confirmImpact(impact, {
        title, intro: round ? t('The impact changed since you reviewed it. Check it again.') : intro,
      });
      if (!ok) return null;
    } else if (plainConfirm && !(await plainConfirm())) {
      return null;
    }
    try {
      return await postConfirmed(path, p.token ? { ...body, previewToken: p.token, ...(blocksAccounts(impact) ? { confirmServiceAccountImpact: true } : {}) } : body);
    } catch (err) {
      if (!['preview_stale', 'preview_required'].includes(err.code)) throw err;
    }
  }
  throw new Error(t('The impact keeps changing, so nothing was saved. Try again in a few minutes.'));
}

function capsConfigured() {
  return Boolean(store.boot && store.boot.capsApi && store.boot.capsApi.configured);
}

/* ------------------------------------------------------------------ writes that can block a service account */

function accountFacts(details) {
  const rows = (details && Array.isArray(details.service_accounts) ? details.service_accounts : []);
  const unknown = t('Unknown');
  return h('div', { class: 'stack' }, rows.length ? null : h('p', { class: 'text-warning' }, t('It is not known which service accounts this affects. All that use the denied services would stop.')), rows.map((a) => kv([
    [t('Service account'), h('span', { class: 'cell-mono' }, a.email)],
    [t('Projects that use it'), (a.projects || []).join(', ') || unknown],
    [t('Requests in the last 24 hours'), isNum(a.requests_24h) ? fmt.int(a.requests_24h) : unknown],
    [t('Last used'), a.last_used ? fmt.relative(a.last_used) : unknown],
  ])), details && details.telemetry && details.telemetry !== 'ok' ? h('p', { class: 'text-warning' }, t('Usage could not be read completely, so the account may be used more than shown.')) : null,
  details && details.applies_to_future_service_accounts ? h('p', { class: 'text-warning' }, t('This also applies to service accounts that appear later.')) : null);
}

/**
 * POST of a write that does not need an impact confirmation (such as an unblock or lift), with in-flight deduplication
 * and the "Still working" notice when Google Cloud IAM reads take longer than 5 seconds.
 */
export function postAction(path, body) {
  const key = `act:${path} ${JSON.stringify(body)}`;
  if (!waiting.has(key)) waiting.set(key, patiently(api.post(path, body)).finally(() => waiting.delete(key)));
  return waiting.get(key);
}

/**
 * POST of a rule that can cut someone off. The server answers with who that would be, or with what a service account is
 * used for; the administrator confirms it and the same request is sent again. Resolves to null when they cancel.
 */
export function postConfirmed(path, body) {
  // A second click while the first request waits gets the same answer instead of a second write.
  const key = `${path} ${JSON.stringify(body)}`;
  if (!waiting.has(key)) waiting.set(key, sendConfirmed(path, body).finally(() => waiting.delete(key)));
  return waiting.get(key);
}

const waiting = new Map();

/** Writes an inline modal error, using warning styling when a write timed out with an unknown result. */
export function showInlineWriteError(el, err) {
  const unknown = isUnknownResult(err);
  el.className = unknown ? 'field-warning' : 'field-error';
  el.textContent = unknown ? `${t('Result unknown')}: ${errorText(err)}` : errorText(err);
}

/** Says why it takes long when an answer needs more than a few seconds. */
export async function patiently(request) {
  let note = null;
  const timer = setTimeout(() => {
    note = toast({ title: t('Still working'), text: t('Google Cloud access policies are being read. This can take a few minutes. Keep this page open.'), tone: 'info', timeout: 180000 });
  }, 5000);
  try {
    return await request;
  } finally {
    clearTimeout(timer);
    if (note) note();
  }
}

async function sendConfirmed(path, body) {
  let sent = body;
  for (let round = 0; round < 5; round += 1) {
    try {
      return await patiently(api.post(path, sent));
    } catch (err) {
      const impact = err.details && err.details.preview;
      if (impact) {
        const again = err.code === 'preview_stale';
        const ok = await confirmImpact(impact, { intro: again ? t('The impact changed since you reviewed it. Check it again.') : t('This is what the rule does with the usage so far.') });
        if (!ok) return null;
        sent = { ...sent, previewToken: impact.token, ...(blocksAccounts(impact) ? { confirmServiceAccountImpact: true } : {}) };
      } else if (err.code === 'service_account_confirmation_required') {
        const ok = await confirmDialog({
          title: t('This can stop an application'),
          message: t('Every application that uses the service account loses the denied services. Check with its owner first.'),
          details: accountFacts(err.details), confirmLabel: t('Block anyway'), tone: 'danger', requireText: 'BLOCK',
        });
        if (!ok) return null;
        // The confirmed request is another request for the Caps API, so it needs an idempotency key of its own.
        const key = sent.idempotencyKey && !sent.confirmServiceAccountImpact ? { idempotencyKey: `${sent.idempotencyKey}-c` } : {};
        sent = { ...sent, ...key, confirmServiceAccountImpact: true };
      } else {
        throw err;
      }
    }
  }
  throw new Error(t('The impact keeps changing, so nothing was saved. Try again in a few minutes.'));
}

/** Asks for the impact of a cap that a new group was saved without. Resolves to true when it is to be saved. */
export function confirmPending(pending) {
  if (!pending || !pending.preview) return Promise.resolve(false);
  return confirmImpact(pending.preview, { title: t('The group is saved, its cap is not'), intro: t('Confirm the impact to turn the cap on. If you close this, the group stays without a cap.') });
}

const amountInput = (v, label) => textInput({ value: isNum(v) ? String(v) : '', type: 'number', placeholder: t('No limit'), attrs: { min: 0, step: 'any', 'aria-label': label } });

function readAmount(input, integer = false) {
  const raw = input.value.trim();
  if (raw === '') return null;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 && (!integer || Number.isInteger(n)) ? n : NaN;
}

export function serviceChecks(selected, onChange) {
  const on = new Set(selected);
  return h('div', { class: 'row wrap', role: 'group', 'aria-label': t('Services') }, SERVICE_KEYS.map((s) => {
    const cb = h('input', { type: 'checkbox', class: 'agy-row-check', checked: on.has(s) ? true : null, value: s });
    cb.addEventListener('change', () => { if (cb.checked) on.add(s); else on.delete(s); onChange(SERVICE_KEYS.filter((k) => on.has(k))); });
    return h('label', { class: 'row' }, cb, SERVICE_LABELS[s]);
  }));
}

/** Rows "project, amount, action" for one service account. Fields of a stored entry that are not shown are kept. */
function projectRows(initial, ccy, projects) {
  const rows = [];
  const host = h('div', { class: 'stack-sm' });
  const listId = `sa-projects-${Date.now()}`;
  const add = (pid = '', caps = {}) => {
    const p = textInput({ value: pid, mono: true, placeholder: t('Project ID'), attrs: { list: listId, 'aria-label': t('Project ID'), spellcheck: 'false' } });
    const cost = amountInput(caps.costCap, t('Cost cap'));
    const row = { p, cost, caps, action: caps.onLimit || '' };
    const act = selectInput([{ value: '', label: t('Same as above') }, ...Object.entries(ON_LIMIT_LABELS).map(([value, label]) => ({ value, label: t(label) }))], row.action, (v) => { row.action = v; }, { 'aria-label': t('When the cap is reached') });
    row.el = h('div', { class: 'row nowrap' }, p, cost, h('span', { class: 'muted' }, ccy), act, button({ icon: 'trash', size: 'sm', variant: 'ghost', title: t('Remove'), onClick: () => { rows.splice(rows.indexOf(row), 1); row.el.remove(); } }));
    rows.push(row);
    host.append(row.el);
  };
  Object.entries(initial || {}).forEach(([pid, caps]) => add(pid, caps));
  const read = () => {
    const out = {};
    for (const r of rows) {
      const pid = r.p.value.trim().toLowerCase();
      const cost = readAmount(r.cost);
      if (!pid && cost === null) continue;
      const keeps = isNum(r.caps.tokenCap) || isNum(r.caps.requestCap) || r.caps.serviceCaps;
      if (!pid || Number.isNaN(cost) || (cost === null && !keeps)) return { error: t('Enter a project ID and an amount for every project.') };
      out[pid] = { ...r.caps, costCap: cost, onLimit: r.action || null };
    }
    return { value: Object.keys(out).length ? out : null };
  };
  return {
    read,
    el: h('div', { class: 'stack-sm' }, h('datalist', { id: listId }, projects.map((x) => h('option', { value: x }))), host,
      button({ label: t('Add project'), icon: 'plus', size: 'sm', onClick: () => add() })),
  };
}

/**
 * The cap of one service account: what happens when it is reached (alert only unless chosen otherwise), which services
 * count, an amount in total, per service and per project, and an end. `row` is a list row or the drawer's {email, ...iam}.
 */
export function editAccountCap(row, { currency = 'USD', projects = [], metered = [], onSaved = null } = {}) {
  if (!requireAdmin(t('Set a cap for the service account'))) return null;
  const rule = row.exception && row.exception.type === 'limit' ? row.exception : {};
  const undecided = Boolean(rule.type) && !rule.onLimit;   // an older rule: it follows the enforcement mode
  const state = {
    action: rule.onLimit || (undecided ? '' : 'notify'),
    services: rule.meteredServices || (metered.length ? metered : ['gemini_platform']),
    until: rule.until ? String(rule.until).slice(0, 10) : '',
  };
  const help = h('p', { class: 'cell-sub', role: 'status' });
  const warn = h('div');
  const syncAction = () => {
    help.textContent = state.action ? t(ON_LIMIT_HELP[state.action]) : t('This cap was set before you could choose. It blocks in automatic mode and waits for review in manual mode. Choose what it should do from now on.');
    mount(warn, state.action === 'block' ? banner({ tone: 'warning', text: t('Saving shows which projects use this account before anything is blocked.') }) : null);
  };
  const actions = segmented(Object.entries(ON_LIMIT_LABELS).map(([value, label]) => ({ value, label: t(label) })), state.action, (v) => { state.action = v; syncAction(); }, { label: t('When the cap is reached') });
  const cost = amountInput(rule.costCap, t('Total cost cap'));
  const tokens = amountInput(rule.tokenCap, t('Token cap'));
  const requests = amountInput(rule.requestCap, t('Request cap'));
  const stored = rule.serviceCaps || {};
  const perService = Object.fromEntries(SERVICE_KEYS.map((s) => [s, amountInput((stored[s] || {}).costCap, t('Cost cap for {service}', { service: SERVICE_LABELS[s] }))]));
  const perProject = projectRows(rule.projectCaps, currency, projects);
  const until = textInput({ value: state.until, type: 'date', attrs: { 'aria-label': t('End date') } });
  const err = h('div', { class: 'field-error', role: 'alert' });
  const save = button({ label: t('Save cap'), variant: 'primary' });
  syncAction();
  const m = openModal({
    title: t('Cap for a service account'),
    subtitle: row.email,
    wide: true,
    body: (el) => append(el, [
      field({ label: t('When the cap is reached'), control: h('div', { class: 'stack-sm' }, actions, help) }), warn,
      field({ label: t('Services that count toward the cap'), help: t('Applies to this account only. The services of the default policy do not change.'), control: serviceChecks(state.services, (v) => { state.services = v; }) }),
      h('div', { class: 'field-row' },
        field({ label: t('Total cost cap ({ccy})', { ccy: currency }), control: cost }),
        field({ label: t('Token cap'), control: tokens }),
        field({ label: t('Request cap'), control: requests })),
      h('div', { class: 'field-row' }, SERVICE_KEYS.map((s) => field({ label: t('{service} only ({ccy})', { service: SERVICE_LABELS[s], ccy: currency }), help: t('Reaching it affects this service only.'), control: perService[s] }))),
      field({ label: t('Caps per project'), control: perProject.el }),
      field({ label: t('End date (optional)'), help: t('The cap is removed at the end of this day (UTC).'), control: until }),
      h('p', { class: 'cell-sub' }, t('Calls that carry a user label in the request header count toward that person, not toward this account.')),
      err]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), save]),
  });
  m.dialog.setAttribute('data-testid', 'account-cap');
  save.addEventListener('click', async () => {
    err.className = 'field-error';
    err.textContent = '';
    const total = { costCap: readAmount(cost), tokenCap: readAmount(tokens, true), requestCap: readAmount(requests, true) };
    const amounts = Object.fromEntries(SERVICE_KEYS.map((s) => [s, readAmount(perService[s])]));
    const pr = perProject.read();
    if ([...Object.values(total), ...Object.values(amounts)].some(Number.isNaN)) { err.textContent = t('Caps must be numbers of zero or more (token and request caps are whole numbers).'); return; }
    if (pr.error) { err.textContent = pr.error; return; }
    if (!state.action) { err.textContent = t('Choose what happens when the cap is reached.'); return; }
    if (!state.services.length) { err.textContent = t('Select at least one service.'); return; }
    const serviceCaps = {};
    SERVICE_KEYS.forEach((s) => {
      const kept = stored[s] || {};
      if (amounts[s] !== null || isNum(kept.tokenCap) || isNum(kept.requestCap)) serviceCaps[s] = { ...kept, costCap: amounts[s] };
    });
    if (Object.values(total).every((v) => v === null) && !Object.keys(serviceCaps).length && !pr.value) { err.textContent = t('Enter at least one amount.'); return; }
    const missing = Object.keys(serviceCaps).filter((s) => !state.services.includes(s));
    if (missing.length) { err.textContent = t('Select {services} as well, or clear its amount.', { services: serviceNames(missing) }); return; }
    setBusy(save, true, t('Saving'));
    err.className = 'field-error';
    try {
      const res = await postConfirmed(EXCEPTIONS_PATH, {
        email: row.email, type: 'limit', scope: 'permanent', ...total, onLimit: state.action, meteredServices: state.services,
        serviceCaps: Object.keys(serviceCaps).length ? serviceCaps : null, projectCaps: pr.value,
        until: until.value ? `${until.value}T23:59:59Z` : null, note: rule.note || t('Service account cap'),
      });
      if (!res) { setBusy(save, false); return; }
      toast({ title: t('Cap saved'), text: `${row.email} \u00b7 ${t(ON_LIMIT_LABELS[state.action])}`, tone: 'success' });
      m.close();
      if (onSaved) onSaved();
    } catch (e) {
      setBusy(save, false);
      showInlineWriteError(err, e);
    }
  });
  return m;
}

/** Blocks a service account now, for the chosen services. The dashboard sign-in is not involved. */
export async function blockAccount(row, { projects = [], onDone = null } = {}) {
  if (!requireAdmin(t('Block the service account'))) return;
  let services = [...SERVICE_KEYS];
  const go = button({ label: t('Continue'), variant: 'danger' });
  const err = h('div', { class: 'field-error', role: 'alert' });
  const m = openModal({
    title: t('Block a service account'),
    subtitle: row.email,
    body: (el) => append(el, [
      banner({ tone: 'warning', title: t('This can stop an application'), text: projects.length ? t('It was used in {projects}. Applications there stop working with the denied services until you unblock it.', { projects: projects.join(', ') }) : t('Applications that use it stop working with the denied services until you unblock it.') }),
      field({ label: t('Services to deny'), control: serviceChecks(services, (v) => { services = v; }) }),
      h('p', { class: 'muted' }, t('To be warned without stopping anything, set a cap that alerts only.')), err]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), go]),
  });
  go.addEventListener('click', async () => {
    err.className = 'field-error';
    err.textContent = '';
    if (!services.length) { err.textContent = t('Select at least one service.'); return; }
    setBusy(go, true, t('Checking'));
    try {
      const res = await postConfirmed('/api/v1/users/access-action', { email: row.email, action: 'block_all', services });
      setBusy(go, false);
      if (!res) return;
      toast({ title: t('Service account blocked'), text: `${row.email} \u00b7 ${serviceNames(services)}`, tone: 'success' });
      m.close();
      if (onDone) onDone();
    } catch (e) {
      setBusy(go, false);
      showInlineWriteError(err, e);
    }
  });
}

/**
 * Fine-grained cap controls for a person's rule (Caps API 1.9.0+): what happens when the cap is reached (empty =
 * follow the enforcement mode), which services count (empty = default policy), and per-service cost caps.
 * Reused by both `editPersonCap` (Antigravity page) and `editPersonCapModal` (user drawer).
 */
export function personFineFields(rule, { currency = 'USD', metered = [] } = {}) {
  const r = rule && rule.type === 'limit' ? rule : {};
  const stored = r.serviceCaps || {};
  const state = {
    action: r.onLimit || '',
    services: Array.isArray(r.meteredServices) ? [...r.meteredServices] : [],
  };
  const onLimitSel = selectInput(
    [{ value: '', label: t('Follow the enforcement mode') }, ...Object.entries(ON_LIMIT_LABELS).map(([value, label]) => ({ value, label: t(label) }))],
    state.action, (v) => { state.action = v; }, { 'aria-label': t('When the cap is reached') },
  );
  const perService = Object.fromEntries(SERVICE_KEYS.map((s) => [
    s, amountInput((stored[s] || {}).costCap, t('Cost cap for {service}', { service: SERVICE_LABELS[s] })),
  ]));
  const hasServices = state.services.length > 0 || Object.keys(stored).length > 0;
  const defSvcText = serviceNames(metered && metered.length ? metered : ['antigravity']);
  const svcDetails = h('details', { class: 'ag-details', open: hasServices ? true : null },
    h('summary', null, t('Services & per-service caps (optional)')),
    h('div', { class: 'stack' },
      field({
        label: t('Services that count toward the cap'),
        help: t('Leave all unchecked to follow the default policy ({services}).', { services: defSvcText }),
        control: serviceChecks(state.services, (v) => { state.services = v; }),
      }),
      h('div', { class: 'field-row' }, SERVICE_KEYS.map((s) => field({
        label: t('{service} only ({ccy})', { service: SERVICE_LABELS[s], ccy: currency }),
        help: t('Reaching it affects this service only.'),
        control: perService[s],
      })))));
  const el = h('div', { class: 'stack' },
    field({ label: t('When the cap is reached'), control: onLimitSel }),
    svcDetails);
  const read = () => {
    const amounts = Object.fromEntries(SERVICE_KEYS.map((s) => [s, readAmount(perService[s])]));
    if (Object.values(amounts).some(Number.isNaN)) {
      return { error: t('Caps must be numbers of zero or more (token and request caps are whole numbers).') };
    }
    const serviceCaps = {};
    SERVICE_KEYS.forEach((s) => {
      const kept = stored[s] || {};
      if (amounts[s] !== null || isNum(kept.tokenCap) || isNum(kept.requestCap)) {
        serviceCaps[s] = { ...kept, costCap: amounts[s] };
      }
    });
    if (state.services.length) {
      const missing = Object.keys(serviceCaps).filter((s) => !state.services.includes(s));
      if (missing.length) {
        return { error: t('Select {services} as well, or clear its amount.', { services: serviceNames(missing) }) };
      }
    }
    return {
      onLimit: state.action || null,
      meteredServices: state.services.length ? state.services : null,
      serviceCaps: Object.keys(serviceCaps).length ? serviceCaps : null,
    };
  };
  return { el, read };
}

/**
 * Sets or edits an individual cap for one person from the user drawer (when Caps API 1.9.0 ruleActions is available).
 * Supports total cost/token/request caps, `onLimit`, `meteredServices`, `serviceCaps`, per-project caps and end date.
 */
export function editPersonCapModal(row, { currency = 'USD', projects = [], metered = [], onSaved = null } = {}) {
  if (!requireAdmin(t('Set a cap'))) return null;
  const rule = row.exception && row.exception.type === 'limit' ? row.exception : {};
  const fine = personFineFields(rule, { currency, metered });
  const cost = amountInput(rule.costCap, t('Total cost cap'));
  const tokens = amountInput(rule.tokenCap, t('Token cap'));
  const requests = amountInput(rule.requestCap, t('Request cap'));
  const perProject = projectRows(rule.projectCaps, currency, projects);
  const until = textInput({ value: rule.until ? String(rule.until).slice(0, 10) : '', type: 'date', attrs: { 'aria-label': t('End date') } });
  const err = h('div', { class: 'field-error', role: 'alert' });
  const save = button({ label: t('Save cap'), variant: 'primary' });
  const m = openModal({
    title: rule.type ? t('Edit cap') : t('Set a cap'),
    subtitle: row.email,
    wide: true,
    body: (el) => append(el, [
      h('div', { class: 'field-row' },
        field({ label: t('Total cost cap ({ccy})', { ccy: currency }), control: cost }),
        field({ label: t('Token cap'), control: tokens }),
        field({ label: t('Request cap'), control: requests })),
      fine.el,
      field({ label: t('Caps per project'), control: perProject.el }),
      field({ label: t('End date (optional)'), help: t('The cap is removed at the end of this day (UTC).'), control: until }),
      err]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), save]),
  });
  m.dialog.setAttribute('data-testid', 'person-cap');
  save.addEventListener('click', async () => {
    err.className = 'field-error';
    err.textContent = '';
    const total = { costCap: readAmount(cost), tokenCap: readAmount(tokens, true), requestCap: readAmount(requests, true) };
    const f = fine.read();
    const pr = perProject.read();
    if (Object.values(total).some(Number.isNaN)) {
      err.textContent = t('Caps must be numbers of zero or more (token and request caps are whole numbers).');
      return;
    }
    if (f.error) { err.textContent = f.error; return; }
    if (pr.error) { err.textContent = pr.error; return; }
    if (Object.values(total).every((v) => v === null) && !f.serviceCaps && !pr.value) {
      err.textContent = t('Enter at least one amount.');
      return;
    }
    setBusy(save, true, t('Saving'));
    try {
      const res = await postConfirmed(EXCEPTIONS_PATH, {
        email: row.email, type: 'limit', scope: 'permanent', ...total,
        ...(rule.capScope ? { capScope: rule.capScope } : {}),
        onLimit: f.onLimit, meteredServices: f.meteredServices, serviceCaps: f.serviceCaps, projectCaps: pr.value,
        until: until.value ? `${until.value}T23:59:59Z` : null, note: rule.note || t('Individual cost cap'),
      });
      if (!res) { setBusy(save, false); return; }
      toast({
        title: t('Cap saved'),
        text: f.onLimit ? `${row.email} \u00b7 ${t(ON_LIMIT_LABELS[f.onLimit])}` : row.email,
        tone: 'success',
      });
      m.close();
      if (onSaved) onSaved();
    } catch (e) {
      setBusy(save, false);
      showInlineWriteError(err, e);
    }
  });
  return m;
}

export async function unblockAccount(row, { onDone = null } = {}) {
  if (!requireAdmin(t('Unblock the service account'))) return;
  const ok = await confirmDialog({
    title: t('Unblock a service account'), message: t('{email} gets the denied services back within a few minutes. Its cap, if it has one, still applies.', { email: row.email }),
    confirmLabel: t('Unblock'),
  });
  if (!ok) return;
  try {
    const r = (await postAction('/api/v1/users/access-action', { email: row.email, action: 'unblock_all' })).data || {};   // never asks first
    const groups = r.groupBlocks || [];
    toast({
      title: groups.length ? t('Still blocked by a group') : t('Service account unblocked'),
      text: groups.length ? t('{email} is in a blocked group: {list}. Unblock the group to restore access.', { email: row.email, list: groups.join(', ') })
        : (r.capOnHold ? t('{email}: its older rule blocks nothing more until you save it again.', { email: row.email }) : row.email),
      tone: groups.length ? 'warning' : 'success', timeout: groups.length || r.capOnHold ? 12000 : 4800,
    });
    if (onDone) onDone();
  } catch (e) {
    toast(writeErrorToast(e, t('Action refused')));
  }
}

const RESOLUTION_LABELS = { priority: 'The group with the best priority decides', strictest: 'The lowest cap of all groups applies' };
const RESOLUTION_HELP = {
  priority: 'Only the cap of the group with the lowest priority number counts. The caps of the other groups are ignored.',
  strictest: 'For each limit (cost, tokens, requests) the lowest amount of all groups applies, and a block of any group blocks the person. An individual cap still comes first. This can suspend people who are under their cap today; the impact is shown before anything is saved.',
};

/** The warning levels in `text` ("75, 90"): sorted whole percentages, [] for the default, or null when invalid. */
export function parseLevels(text) {
  const parts = String(text || '').split(/[\s,;%]+/).filter(Boolean);
  const list = [...new Set(parts.map(Number))].sort((a, b) => a - b);
  return list.length <= 5 && list.every((n) => Number.isInteger(n) && n >= 1 && n <= 100) ? list : null;
}

/**
 * Which cap applies to a person in several groups, and the warning levels people see. null when the Caps API has neither
 * setting. read() gives {values} with only what changed (so nothing is pinned by accident), or {error}.
 */
export function groupWarningFields(policy, features) {
  if (!features.groupResolution && !features.warningThresholds) return null;
  const saved = policy.groupResolution || 'priority';
  const levels = Array.isArray(policy.userWarningThresholds) ? policy.userWarningThresholds : [];
  let resolution = saved;
  const help = h('p', { class: 'cell-sub', role: 'status' }, t(RESOLUTION_HELP[resolution]));
  const select = selectInput(Object.entries(RESOLUTION_LABELS).map(([value, label]) => ({ value, label: t(label) })), resolution,
    (v) => { resolution = v; help.textContent = t(RESOLUTION_HELP[v]); }, { 'aria-label': t('People in several groups') });
  const input = textInput({ value: levels.join(', '), placeholder: '75, 90', attrs: { inputmode: 'numeric', 'aria-label': t('Warning levels (%)') } });
  const el = h('div', { class: 'stack' },
    features.groupResolution ? field({ label: t('People in several groups'), control: h('div', { class: 'stack-sm' }, select, help) }) : null,
    features.warningThresholds ? field({ label: t('Warning levels (%)'), help: t('Percent of a cap at which a person\u2019s quota status turns to a warning. Up to 5 whole numbers from 1 to 100. Empty = default. Warnings never suspend anyone.'), control: input }) : null);
  const read = () => {
    const values = {};
    if (features.groupResolution && resolution !== saved) values.group_resolution = resolution;
    if (features.warningThresholds) {
      const next = parseLevels(input.value);
      if (!next) return { error: t('Enter up to 5 warning levels as whole numbers from 1 to 100.') };
      if (next.join() !== levels.join()) values.user_warning_thresholds = next;
    }
    return { values };
  };
  return { el, read };
}

/** One line for the policy card: how several group caps are combined. */
export function resolutionText(policy) {
  return t(RESOLUTION_LABELS[policy.groupResolution] || RESOLUTION_LABELS.priority);
}

/** Services and service account mode of the default policy, for the policy editor. */
export function policyServicesField(policy, features, state) {
  const legacy = !features.policyPreview;
  const checks = serviceChecks(state.services, (v) => { state.services = v; });
  if (legacy) {
    return h('div', { class: 'stack-sm' },
      kv([[t('Services'), serviceNames(state.services)]]),
      banner({ tone: 'info', title: t('Upgrade the Caps API to choose services here'), text: t('Choosing services with a preview of who is affected, and caps for service accounts, need Caps API 1.9.0 or newer. Everything else works as before.') }));
  }
  const inherit = switchInput({
    checked: state.accounts === 'inherit', label: t('Default caps also block service accounts'),
    onChange: (v) => { state.accounts = v ? 'inherit' : 'explicit_only'; },
  });
  return h('div', { class: 'stack' },
    policy.capsUsageSource === 'logging' ? banner({ tone: 'info', text: t('The Caps API runs without BigQuery, so it has no Gemini Enterprise counts: a cap on Gemini Enterprise cannot be measured.') }) : null,
    field({ label: t('Services that count toward the caps and are denied when a cap is reached'), help: t('A person keeps the services that are not selected.'), control: checks }),
    features.serviceAccountCaps ? field({ label: t('Service accounts'), help: t('Off (recommended): the default caps only alert about service accounts. A cap set on one account can still block it.'), control: h('div', { class: 'row' }, inherit) }) : null);
}
