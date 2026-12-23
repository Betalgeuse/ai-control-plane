/**
 * Requests of people for a higher cap (Caps API /v1/cap-requests): the administrators' list with approve, reject and
 * cancel. The server checks the role again; an approval becomes a normal cap rule of that person.
 *
 * Every decision carries an idempotency key that stays the same while the same decision is sent again, so an answer
 * that got lost never turns into a second decision.
 */
import { h, mount, append } from '../core/dom.js';
import { t } from '../core/i18n.js';
import { fmt, isNum, DASH } from '../core/format.js';
import { api, isAbort } from '../core/api.js';
import {
  badge, banner, button, card, dataTable, emptyState, errorState, field, kv, openModal, requireAdmin, selectInput, setBusy,
  skeleton, textInput, toast,
} from '../core/components.js';
import { errorText, isUnknownResult } from '../core/messages.js';
import { identityCell, postConfirmed } from './_accounts.js';

const PATH = '/api/v1/governance/antigravity/cap-requests';

const STATUS_LABELS = { open: 'Awaiting a decision', approved: 'Approved', rejected: 'Rejected', cancelled: 'Cancelled' };
const STATUS_TONES = { open: 'warning', approved: 'success', rejected: 'danger', cancelled: 'neutral' };
const DURATION_LABELS = { period_end: 'Until the period resets', permanent: 'Permanent' };
const RESTORE_LABELS = {
  pending: 'Goes back to the earlier cap at the reset', restored: 'Back to the earlier cap',
  skipped_admin_modified: 'Kept, because an administrator changed the cap meanwhile',
};
const CAP_LABELS = { costCap: 'Cost cap', tokenCap: 'Token cap', requestCap: 'Request cap' };
const CAP_KEYS = Object.keys(CAP_LABELS);

function amountText(key, value, currency) {
  if (!isNum(value)) return DASH;
  if (value === 0) return t('No limit');
  return key === 'costCap' ? fmt.currency(value, currency || 'USD') : fmt.int(value);
}

/** "Cost cap: 20.00 USD" lines of the caps that are set in `amounts`. */
export function capAmounts(amounts, currency, keys = null) {
  const list = (keys || CAP_KEYS).filter((k) => amounts && isNum(amounts[k]));
  return list.length ? list.map((k) => `${t(CAP_LABELS[k])}: ${amountText(k, amounts[k], currency)}`).join(' \u00b7 ') : DASH;
}

/** A random key of 32 hex characters. */
function newKey() {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Returns the same key for the same payload and a new one when the payload changed. */
export function keyKeeper(make = newKey) {
  let last = null;
  let key = null;
  return (payload) => {
    const text = JSON.stringify(payload);
    if (text !== last) { last = text; key = make(); }
    return key;
  };
}

/** Reads the amount fields of an approval: {approved} or {error}. */
export function readApproval(values) {
  const approved = {};
  for (const [key, raw] of Object.entries(values)) {
    const text = String(raw === null || raw === undefined ? '' : raw).trim();
    const n = Number(text);
    if (!text || !Number.isFinite(n) || n <= 0 || (key !== 'costCap' && !Number.isInteger(n))) {
      return { error: t('Enter an amount above zero (token and request caps are whole numbers).') };
    }
    approved[key] = n;
  }
  return Object.keys(approved).length ? { approved } : { error: t('Enter an amount above zero (token and request caps are whole numbers).') };
}

function requestFacts(r) {
  const asked = CAP_KEYS.filter((k) => isNum((r.requested || {})[k]));
  return kv([
    [t('Requested cap'), h('span', { class: 'fw-600' }, capAmounts(r.requested, r.currency))],
    [t('Cap when asked'), capAmounts(r.current, r.currency, asked)],
    [t('Reason given'), r.reason || DASH],
    [t('Asked for'), t(DURATION_LABELS[r.duration] || r.duration || DASH)],
    [t('Requested at'), fmt.dateTime(r.createdAt)],
  ]);
}

/** The decision dialog. `action`: approve | reject | cancel. `done(changed)` runs after a decision or when the list is out of date. */
function openDecision(r, action, done) {
  const approve = action === 'approve';
  const text = {
    approve: { title: t('Approve a higher cap'), go: t('Approve'), ok: t('Request approved') },
    reject: { title: t('Reject the request'), go: t('Reject'), ok: t('Request rejected') },
    cancel: { title: t('Cancel the request'), go: t('Cancel the request'), ok: t('Request cancelled') },
  }[action];
  const inputs = {};
  if (approve) {
    CAP_KEYS.filter((k) => isNum((r.requested || {})[k])).forEach((k) => {
      inputs[k] = textInput({ value: String(r.requested[k]), type: 'number', attrs: { min: 0, step: k === 'costCap' ? 'any' : 1, 'aria-label': t(CAP_LABELS[k]) } });
    });
  }
  let duration = r.duration === 'permanent' ? 'permanent' : 'period_end';
  const note = textInput({ value: '', attrs: { maxlength: 200, 'aria-label': t('Note (optional)') } });
  const err = h('div', { class: 'field-error', role: 'alert' });
  const go = button({ label: text.go, variant: approve ? 'primary' : 'danger' });
  const keyOf = keyKeeper();
  const m = openModal({
    title: text.title,
    subtitle: r.email,
    body: (el) => append(el, [
      requestFacts(r),
      approve ? h('div', { class: 'field-row' }, Object.entries(inputs).map(([k, input]) => field({
        label: k === 'costCap' ? t('Approved cost cap ({ccy})', { ccy: r.currency || 'USD' }) : t(CAP_LABELS[k]),
        help: t('You can approve another amount. It cannot be below the current cap.'), control: input,
      }))) : null,
      approve ? field({
        label: t('How long it applies'),
        help: t('Until the period resets: the person then goes back to the cap they had before.'),
        control: selectInput(Object.entries(DURATION_LABELS).map(([value, label]) => ({ value, label: t(label) })), duration, (v) => { duration = v; }, { 'aria-label': t('How long it applies') }),
      }) : null,
      action === 'cancel' ? banner({ tone: 'info', text: t('Use this when the request no longer applies. The cap does not change.') }) : null,
      field({ label: t('Note (optional)'), help: t('Shown with the request.'), control: note }),
      err]),
    footer: (el) => append(el, [button({ label: t('Close'), onClick: () => m.close() }), go]),
  });
  m.dialog.setAttribute('data-testid', `cap-request-${action}`);
  go.addEventListener('click', async () => {
    err.className = 'field-error';
    err.textContent = '';
    const payload = { id: r.id, note: String(note.value || '').trim() || null };
    if (approve) {
      const got = readApproval(Object.fromEntries(Object.entries(inputs).map(([k, input]) => [k, input.value])));
      if (got.error) { err.textContent = got.error; return; }
      payload.approved = got.approved;
      payload.duration = duration;
    }
    setBusy(go, true, t('Saving'));
    try {
      const res = await postConfirmed(`${PATH}/${action}`, { ...payload, idempotencyKey: keyOf(payload) });
      setBusy(go, false);
      if (!res) return;
      const got = (res.data && res.data.request) || {};
      toast({ title: text.ok, text: approve ? `${r.email} \u00b7 ${capAmounts(got.approved || payload.approved, got.currency || r.currency)}` : r.email, tone: 'success' });
      m.close();
      done(approve);
    } catch (e) {
      setBusy(go, false);
      if (e.details && e.details.reload) {   // someone else decided, or the request is gone: the list is out of date
        toast({ title: t('The request changed meanwhile'), text: errorText(e), tone: 'warning', timeout: 9000 });
        m.close();
        done(false);
        return;
      }
      const unknown = isUnknownResult(e);
      err.className = unknown ? 'field-warning' : 'field-error';
      err.textContent = unknown ? `${t('Result unknown')}: ${errorText(e)} ${t('Sending the same decision again is safe.')}` : errorText(e);
    }
  });
  return m;
}

/** Columns of the request list. Exported for the tests. */
export function requestColumns(onAction) {
  return [
    { key: 'email', label: t('User'), render: (r) => identityCell(r), value: (r) => r.email },
    { key: 'requested', label: t('Requested cap'), render: (r) => h('div', { class: 'cell-stack' }, h('span', { class: 'fw-600' }, capAmounts(r.requested, r.currency)), h('span', { class: 'cell-sub' }, t('Now: {cap}', { cap: capAmounts(r.current, r.currency, CAP_KEYS.filter((k) => isNum((r.requested || {})[k]))) }))), value: (r) => capAmounts(r.requested, r.currency) },
    { key: 'reason', label: t('Reason given'), wrap: true, render: (r) => h('div', { class: 'cell-stack' }, h('span', null, r.reason || DASH), h('span', { class: 'cell-sub' }, t(DURATION_LABELS[r.duration] || r.duration || DASH))), value: (r) => r.reason || '' },
    { key: 'createdAt', label: t('Requested at'), render: (r) => h('div', { class: 'cell-stack' }, h('span', null, fmt.dateTime(r.createdAt)), h('span', { class: 'cell-sub' }, fmt.relative(r.createdAt))), value: (r) => r.createdAt },
    {
      key: 'status', label: t('Status'),
      render: (r) => h('div', { class: 'cell-stack' },
        badge(t(STATUS_LABELS[r.status] || r.status || DASH), STATUS_TONES[r.status] || 'neutral', { size: 'sm', dot: true }),
        r.approved ? h('span', { class: 'cell-sub' }, capAmounts(r.approved, r.currency)) : null,
        r.decidedAt ? h('span', { class: 'cell-sub', title: r.decidedBy || null }, fmt.dateTime(r.decidedAt)) : null,
        r.note ? h('span', { class: 'cell-sub' }, r.note) : null,
        r.restoreStatus ? h('span', { class: 'cell-sub' }, `${t(RESTORE_LABELS[r.restoreStatus] || r.restoreStatus)}${r.restoreStatus === 'pending' && r.restoreAt ? ` (${fmt.dateTime(r.restoreAt)})` : ''}`) : null),
      value: (r) => r.status || '',
    },
    {
      key: 'actions', label: '', actions: true,
      render: (r) => (r.status !== 'open' ? null : h('div', { class: 'row nowrap' },
        button({ label: t('Approve'), size: 'sm', variant: 'primary', onClick: () => onAction(r, 'approve') }),
        button({ label: t('Reject'), size: 'sm', onClick: () => onAction(r, 'reject') }),
        button({ label: t('Cancel the request'), size: 'sm', variant: 'ghost', onClick: () => onAction(r, 'cancel') }))),
    },
  ];
}

/**
 * The card for administrators. `onCount(n)` gets the number of open requests (null = unknown), `onApproved()` runs
 * after an approval, because it changes the person's cap and can end a suspension.
 */
export function capRequestsCard(ctx, { onCount = null, onApproved = null } = {}) {
  const host = h('div', null, h('div', { class: 'card-body' }, skeleton('lines')));
  const count = h('span');
  let status = 'open';
  let items = [];
  let ac = null;
  const filter = selectInput([['open', STATUS_LABELS.open], ['approved', STATUS_LABELS.approved], ['rejected', STATUS_LABELS.rejected], ['cancelled', STATUS_LABELS.cancelled], ['all', 'All requests']]
    .map(([value, label]) => ({ value, label: t(label) })), status, (v) => { status = v; reload(); }, { 'aria-label': t('Filter by status') });
  const refreshBtn = button({ label: t('Refresh'), icon: 'refresh', size: 'sm', onClick: () => reload(true) });
  const el = card({
    title: h('div', { class: 'row' }, t('Cap increase requests'), count),
    subtitle: t('People who asked for a higher cap. Approving sets a cap for that person and restores access when the new cap allows it.'),
    actions: h('div', { class: 'row' }, filter, refreshBtn),
    flush: true, body: host,
  });
  el.setAttribute('data-testid', 'cap-requests');

  const showCount = (n) => {
    mount(count, isNum(n) && n > 0 ? badge(t('{n} open', { n: fmt.int(n) }), 'warning', { size: 'sm' }) : null);
    if (onCount) onCount(isNum(n) ? n : null);
  };
  const act = (r, action) => {
    if (!requireAdmin(t('Decide on a cap request'))) return;
    openDecision(r, action, (approved) => {
      reload(true);
      if (approved && onApproved) onApproved();
    });
  };
  const draw = (next) => {
    mount(host, items.length ? dataTable({
      columns: requestColumns(act), rows: items, pageSize: 8, searchable: items.length > 8, exportName: 'cap-requests',
      initialSort: { key: 'createdAt', dir: 'desc' },
    }) : emptyState({ icon: 'check-circle', compact: true, title: status === 'open' ? t('No request is waiting') : t('No requests with this status') }),
    next ? h('div', { class: 'card-body' }, button({ label: t('Show more requests'), size: 'sm', onClick: () => reload(false, next) })) : null);
  };
  // One listener for the life of the page: it stops whichever read is running.
  if (ctx.signal) ctx.signal.addEventListener('abort', () => { if (ac) ac.abort(); }, { once: true });
  async function reload(fresh = false, cursor = null) {
    if (ac) ac.abort();
    ac = new AbortController();
    const mine = ac;
    if (ctx.signal && ctx.signal.aborted) return;
    if (!cursor) {
      el.setAttribute('aria-busy', 'true');
      setBusy(refreshBtn, true);
      mount(host, h('div', { class: 'card-body' }, skeleton('lines')));
    }
    try {
      const res = await api.get(PATH, { status, cursor, fresh: fresh ? '1' : null }, { signal: mine.signal });
      if (mine !== ac || mine.signal.aborted) return;
      const d = (res && res.data) || {};
      if (d.supported === false) {   // an older Caps API: nothing to show
        el.hidden = true;
        showCount(null);
        return;
      }
      items = cursor ? [...items, ...(d.items || [])] : (d.items || []);
      showCount(d.openCount);
      draw(d.nextCursor);
    } catch (e) {
      if (isAbort(e) || mine !== ac) return;
      showCount(null);
      mount(host, errorState(e, { compact: true, onRetry: () => reload(true) }));
    } finally {
      if (mine === ac && !cursor) {
        el.removeAttribute('aria-busy');
        setBusy(refreshBtn, false);
      }
    }
  }
  reload();
  return el;
}
