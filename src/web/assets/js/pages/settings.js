/**
 * Settings: white-label branding, workspace data sources, module toggles, model catalog,
 * AI engine, data collection and cost (telemetry discovery, Gemini analysis, field detection hints,
 * BigQuery routing cost controls, official prices and exchange rates), governance policy,
 * access control and deployment information.
 */
import { h, mount, append, debounce, safeImageUrl } from '../core/dom.js';
import { icon } from '../core/icons.js';
import { t, getLocale } from '../core/i18n.js';
import { fmt, isNum, DASH, initials } from '../core/format.js';
import { api, isAbort, setCsrfToken } from '../core/api.js';
import { store, isAdmin, session, isModuleEnabled } from '../core/state.js';
import {
  pageHeader, card, button, banner, badge, statusBadge, switchInput, selectInput, field, textInput, toast, setBusy, kv, chip,
  errorState, skeleton, confirmDialog, emptyState, dataTable, openDrawer, alertPermissionRequired, requireAdmin, codeBlock,
  segmented, openModal, listCell, warningsNotice, openPopover, menuItem, infoTip,
} from '../core/components.js';
import { errorText, serverText, writeErrorToast } from '../core/messages.js';
import { fxRateText, fxSourceLabel, pricingSyncText } from './finops.js';
import { openCapsOnboardingModal } from './_shared.js';
import { saveGovernance, showInlineWriteError } from './_accounts.js';

const TABS = [
  ['general', 'General', 'grid'],
  ['access', 'Access control', 'lock'],
  ['workspace', 'Workspace and data sources', 'database'],
  ['modules', 'Modules', 'power'],
  ['models', 'Model catalog', 'layers'],
  ['ai', 'AI engine', 'spark'],
  ['data-collection', 'Data collection and cost', 'gauge'],
  ['governance', 'Governance policy', 'sliders'],
  ['chargeback', 'Chargeback', 'pie'],
  ['about', 'About', 'info'],
];

const MODULES = [
  ['overview', 'Overview', 'Cross-module KPIs and posture summary.'],
  ['gemini_enterprise', 'Gemini Enterprise', 'Prompts, active users, agent usage, licenses and uploaded files.'],
  ['notebooklm', 'Gemini Notebook', 'Notebook activity and prompts from data access audit logs.'],
  ['model_usage', 'Models & Tokens', 'Per-model token, invocation and cost tracking with the model catalog.'],
  ['agent_gateway', 'Agent Gateway', 'Traffic, authentication outcomes and routing for AI services.'],
  ['agent_registry', 'Agent Registry', 'Unified agent catalog with idle and deprecation detection.'],
  ['agent_deployments', 'Deployments', 'Agent Engine runtimes, identities and per-identity model usage.'],
  ['model_armor', 'Model Armor', 'Screening verdicts, filter matches and blocked content.'],
  ['users', 'Users & Access', 'Per-user activity across surfaces with IAM enforcement state.'],
  ['antigravity', 'Antigravity Controls', 'Usage caps enforced through IAM with safety gates.'],
  ['finops', 'Cost & FinOps', 'Spend, credits, SKUs and AI-assisted spike analysis.'],
  ['chargeback', 'Chargeback', 'Usage cost by person, project and organization unit, with month close.'],
  ['telemetry', 'Telemetry Extensions', 'Auto-discovered telemetry sources and custom connectors.'],
  ['analyst', 'AI Analyst', 'Conversational analytics over governance datasets.'],
  ['forecast', 'Quota Forecast', 'Probability of running out of quota before the next reset, scored against a straight-line baseline.'],
];

function getPath(obj, path) {
  return path.reduce((acc, k) => (acc && typeof acc === 'object' ? acc[k] : undefined), obj);
}

function setPath(obj, path, value) {
  let cur = obj;
  path.slice(0, -1).forEach((k) => { if (!cur[k] || typeof cur[k] !== 'object') cur[k] = {}; cur = cur[k]; });
  cur[path[path.length - 1]] = value;
}

function listToText(v) {
  return Array.isArray(v) ? v.join(', ') : (v || '');
}

function textToList(v) {
  return String(v || '').split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
}

/** One item per line, for values that may contain commas (URLs, Logging filters, display names). */
function textToLines(v) {
  return String(v || '').split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
}

/** Single words separated by commas, spaces or new lines. */
function textToWords(v) {
  return String(v || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
}

const MODEL_KEY_RE = /^[a-z0-9][a-z0-9.\-_]{0,120}$/;
const MODEL_ID_RE = /^[a-z0-9][a-z0-9.\-]{1,80}$/;
const HINT_RE = /^[a-z0-9_.\-]{1,40}$/;
const TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/;
/** Cloud Logging LogSeverity values, lowest first. */
const SEVERITIES = ['DEFAULT', 'DEBUG', 'INFO', 'NOTICE', 'WARNING', 'ERROR', 'CRITICAL', 'ALERT', 'EMERGENCY'];

function isHttpsUrl(v) {
  try {
    const u = new URL(String(v));
    return u.protocol === 'https:' && u.hostname.includes('.') && !u.username && !u.password;
  } catch (e) {
    return false;
  }
}

function isGoogleDocUrl(v) {
  return isHttpsUrl(v) && /(^|\.)google\.(com|dev)$/i.test(new URL(String(v)).hostname);
}

function isPair(v) {
  const parts = String(v).split('=');
  return parts.length === 2 && parts.every((p) => p.trim().length > 0 && p.trim().length <= 120);
}

function isAlias(v) {
  return isPair(v) && String(v).split('=').every((p) => MODEL_KEY_RE.test(p.trim().toLowerCase()));
}

function isHint(v) {
  return HINT_RE.test(String(v).trim().toLowerCase());
}

function intlValues(kind) {
  try {
    return typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf(kind) : [];
  } catch (e) {
    return [];
  }
}

/** Every IANA time zone the browser knows, UTC first. Values in use stay selectable even when the browser lacks them. */
function timezoneChoices(...keep) {
  const zones = intlValues('timeZone');
  const known = new Set(zones);
  const extra = keep.filter((z) => z && z !== 'UTC' && !known.has(z));
  return [...new Set(['UTC', ...extra, ...zones])];
}

/** Every ISO 4217 currency the browser knows, labelled with its name in the active language. */
function currencyChoices(...keep) {
  let names = null;
  try { names = new Intl.DisplayNames([getLocale() === 'ko' ? 'ko' : 'en'], { type: 'currency' }); } catch (e) { names = null; }
  const codes = [...new Set([...keep.filter((c) => /^[A-Z]{3}$/.test(c || '')), ...intlValues('currency')])].sort();
  return codes.map((c) => {
    let name = '';
    try { name = names ? names.of(c) : ''; } catch (e) { name = ''; }
    return { value: c, label: name && name !== c ? `${c} \u00b7 ${name}` : c };
  });
}

export default async function render(ctx) {
  const tab = TABS.some((x) => x[0] === ctx.params[0]) ? ctx.params[0] : 'general';
  const header = pageHeader({ title: t('Settings'), desc: t('Configure the workspace, branding, modules and governance policies. Changes apply immediately to every user.') });
  const nav = h('nav', { class: 'settings-nav', 'aria-label': t('Settings sections') }, TABS.map(([id, label, ic]) => h('button', {
    type: 'button', 'aria-current': id === tab ? 'true' : 'false', onclick: () => ctx.navigate(`#/settings/${id}`),
  }, icon(ic, { size: 15 }), t(label))));
  const panel = h('div', { class: 'settings-panel' }, skeleton('block', 260));
  mount(ctx.root, header, h('div', { class: 'settings-layout' }, nav, panel));

  let data;
  try {
    data = (await api.get('/api/v1/settings', null, { signal: ctx.signal })).data;
  } catch (err) {
    if (isAbort(err) || ctx.signal.aborted) return null;
    mount(panel, card({ body: errorState(err, { onRetry: () => ctx.rerender() }) }));
    return null;
  }
  if (ctx.signal.aborted) return null;
  const editable = Boolean(data.editable) && isAdmin();
  mount(panel);
  if (!editable) {
    panel.append(banner({
      tone: 'neutral',
      iconName: 'lock',
      title: t('Read-only'),
      text: t('Only administrators can change settings. Values are shown for reference.'),
      actions: button({ label: t('Why is this read-only?'), size: 'sm', onClick: () => alertPermissionRequired({ action: t('Change workspace settings') }) }),
    }));
  }
  if (data.persistence && data.persistence.durable === false) {
    panel.append(banner({ tone: 'warning', title: t('Settings are not persisted durably'), text: t('Changes are stored in {backend} and may be lost when the service restarts. Configure a Cloud Storage bucket (storage.gcs_bucket) for durable settings.', { backend: data.persistence.backend }) }));
  }
  const view = { general, workspace, modules, models, ai, 'data-collection': dataCollection, governance, chargeback: chargebackSettings, access, about }[tab];
  await view(ctx, panel, data, editable);
  return null;
}

/* ------------------------------------------------------------------ form helper */

/**
 * Build a settings card for one section.
 * fields: [{ path: ['key'] | ['billing','dataset'], label, help, type, options, mono, min, max, step }] or { heading }.
 * Types: text (default; optional suggestions and check), number (integer, range), switch, select, list (comma
 * separated), words (comma separated words in a text area), lines (one item per line, for values that may contain
 * commas), textarea, time, timezone, currency, prices (administrator model prices), color, custom (field-specific
 * editor: render({ value, set, editable }) returns { el, validate?, focusInvalid? }).
 * resetKeys limits the reset button and the override check to part of a section (several cards share a section);
 * showDefaults adds the deployment default (data.defaults) to the help text of single-value fields.
 * confirm(values) runs after validation and may resolve false to cancel the save.
 */
function sectionForm(ctx, { title, subtitle, section, data, fields, editable, extraActions, sourceObj, resetKeys, showDefaults, intro, cls, confirm }) {
  const scoped = (doc) => (section === 'governance' ? getPath(doc, ['governance', 'antigravity']) : getPath(doc, [section])) || {};
  const effective = sourceObj || scoped(data.effective);
  const overrides = scoped(data.overrides);
  const defaults = showDefaults && data.defaults ? scoped(data.defaults) : null;
  const values = {};
  const err = h('div', { class: 'field-error', role: 'alert' });
  const entries = [];
  const controls = fields.map((f) => {
    if (f.heading) return h('div', { class: 'form-subhead' }, f.heading);
    const cur = getPath(effective, f.path);
    const overridden = getPath(overrides, f.path) !== undefined;
    let control;
    let check = null;
    let focusInvalid = null;
    let onMounted = null;
    let labelExtra = null;
    const set = (v) => setPath(values, f.path, v);
    switch (f.type) {
      case 'switch':
        control = h('div', { class: 'row' }, switchInput({ checked: Boolean(cur), disabled: !editable, label: f.label, onChange: (v) => set(v) }));
        break;
      case 'select':
        control = selectInput(f.options, cur === undefined || cur === null ? '' : String(cur), (v) => set(f.numeric ? Number(v) : v), { disabled: !editable || null, 'aria-label': f.label });
        break;
      case 'number': {
        const initNum = isNum(cur) ? cur : (f.emptyZero ? 0 : null);
        const unlimitedBadge = f.emptyZero ? badge(t('Unlimited'), 'neutral', { size: 'sm' }) : null;
        if (unlimitedBadge) {
          unlimitedBadge.hidden = !(initNum === 0);
          labelExtra = unlimitedBadge;
        }
        const input = textInput({
          value: isNum(initNum) ? String(initNum) : '',
          type: 'number',
          placeholder: f.placeholder || '',
          attrs: { min: f.min, max: f.max, step: f.step || 1, disabled: !editable || null },
          onInput: (v) => {
            const trimmed = String(v === undefined || v === null ? '' : v).trim();
            const parsed = trimmed === '' ? (f.emptyZero ? 0 : null) : Number(trimmed);
            set(parsed);
            if (unlimitedBadge) unlimitedBadge.hidden = !(parsed === 0 || (f.emptyZero && trimmed === ''));
          },
        });
        check = () => numberError(input.value, f);
        control = input;
        break;
      }
      case 'list': {
        const input = textInput({ value: listToText(cur), mono: f.mono, attrs: { disabled: !editable || null, placeholder: f.placeholder || '' }, onInput: (v) => set(textToList(v)) });
        if (f.itemCheck) check = () => listError(textToList(input.value), f);
        control = input;
        break;
      }
      case 'textarea': {
        const ta = h('textarea', { class: ['textarea', f.mono ? 'mono' : ''], rows: f.rows || 3, disabled: !editable || null, placeholder: f.placeholder || '' });
        ta.value = Array.isArray(cur) ? cur.join('\n') : (cur || '');
        ta.addEventListener('input', () => set(f.asList ? textToList(ta.value) : ta.value));
        control = ta;
        break;
      }
      case 'lines':
      case 'words': {
        const words = f.type === 'words';
        const parse = (text) => (words ? textToWords(text) : textToLines(text));
        const ta = h('textarea', { class: ['textarea', f.mono ? 'mono' : ''], rows: f.rows || 3, disabled: !editable || null, placeholder: f.placeholder || '', spellcheck: 'false' });
        ta.value = Array.isArray(cur) ? cur.join(words ? ', ' : '\n') : (cur || '');
        ta.addEventListener('input', () => set(parse(ta.value)));
        if (f.itemCheck) check = () => listError(parse(ta.value), f);
        if (f.appendLine && editable) {
          onMounted = () => {
            const lines = textToLines(ta.value);
            const key = f.appendLine.split('=')[0];
            if (!lines.some((l) => l.split('=')[0].trim().toLowerCase() === key)) {
              ta.value = [...lines, f.appendLine].join('\n');
              set(parse(ta.value));
            }
            ta.scrollIntoView({ block: 'center' });
            ta.focus();
            ta.setSelectionRange(ta.value.length, ta.value.length);
          };
        }
        control = ta;
        break;
      }
      case 'time': {
        const input = textInput({ value: cur || '', type: 'time', attrs: { step: 60, disabled: !editable || null }, onInput: (v) => set(v) });
        check = () => (TIME_RE.test(input.value) ? '' : t('Enter a time such as 00:00.'));
        control = input;
        break;
      }
      case 'date': {
        const input = textInput({ value: cur || '', type: 'date', attrs: { disabled: !editable || null }, onInput: (v) => set(v.trim()) });
        check = () => (!input.value.trim() || /^\d{4}-\d{2}-\d{2}$/.test(input.value.trim()) ? '' : t('Enter a valid start date (YYYY-MM-DD).'));
        control = input;
        break;
      }
      case 'timezone': {
        if (!intlValues('timeZone').length) {
          const input = textInput({ value: cur || '', mono: true, attrs: { disabled: !editable || null, placeholder: f.emptyLabel || 'Area/City', maxlength: 64 }, onInput: (v) => set(v.trim()) });
          control = input;
          break;
        }
        const zones = timezoneChoices(cur, ...(f.keep || []));
        const opts = (f.emptyLabel ? [{ value: '', label: f.emptyLabel }] : []).concat(zones.map((z) => ({ value: z, label: z })));
        control = selectInput(opts, cur || '', (v) => set(v), { disabled: !editable || null, 'aria-label': f.label });
        break;
      }
      case 'currency': {
        if (!intlValues('currency').length) {
          const input = textInput({ value: cur || '', mono: true, attrs: { disabled: !editable || null, placeholder: f.emptyLabel || 'USD', maxlength: 3 }, onInput: (v) => set(v.trim().toUpperCase()) });
          check = () => (/^([A-Za-z]{3})?$/.test(input.value.trim()) ? '' : t('Enter a three-letter currency code such as USD, or leave it empty.'));
          control = input;
          break;
        }
        const opts = (f.emptyLabel ? [{ value: '', label: f.emptyLabel }] : []).concat(currencyChoices(cur));
        control = selectInput(opts, cur || '', (v) => set(v), { disabled: !editable || null, 'aria-label': f.label });
        break;
      }
      case 'prices': {
        const editor = priceEditor({ rows: Array.isArray(cur) ? cur : [], editable, onChange: (list) => set(list) });
        check = () => editor.validate();
        focusInvalid = () => editor.focusInvalid();
        if (f.focusModel && editable) onMounted = () => editor.reveal(f.focusModel);
        control = editor.el;
        break;
      }
      case 'custom': {
        const built = f.render({ value: cur, set, editable });
        if (built.validate) check = () => built.validate();
        if (built.focusInvalid) focusInvalid = () => built.focusInvalid();
        control = built.el;
        break;
      }
      case 'color': {
        const txt = textInput({ value: cur || '#2563EB', mono: true, attrs: { maxlength: 7, disabled: !editable || null } });
        const pick = h('input', { type: 'color', class: 'color-swatch-input', value: /^#[0-9A-Fa-f]{6}$/.test(cur || '') ? cur : '#2563EB', disabled: !editable || null, 'aria-label': f.label });
        pick.addEventListener('input', () => { txt.value = pick.value.toUpperCase(); set(txt.value); });
        txt.addEventListener('input', () => { if (/^#[0-9A-Fa-f]{6}$/.test(txt.value)) pick.value = txt.value; set(txt.value); });
        check = () => (!txt.value.trim() || /^#[0-9A-Fa-f]{6}$/.test(txt.value.trim()) ? '' : t('Enter a 6-digit hex color such as #2563EB.'));
        control = h('div', { class: 'input-group' }, pick, txt);
        break;
      }
      default: {
        const input = textInput({ value: cur === undefined || cur === null ? '' : String(cur), mono: f.mono, attrs: { disabled: !editable || null, placeholder: f.placeholder || '', maxlength: f.maxlength || 512, spellcheck: f.mono ? 'false' : null }, onInput: (v) => set(v) });
        if (f.check) check = () => f.check(input.value.trim());
        if (f.suggestions && f.suggestions.length) {
          const listId = `dl-${f.path.join('-')}-${Math.random().toString(36).slice(2, 8)}`;
          input.setAttribute('list', listId);
          control = h('div', null, input, h('datalist', { id: listId }, f.suggestions.map((s) => h('option', { value: s }))));
        } else {
          control = input;
        }
      }
    }
    const def = defaults ? defaultText(f, getPath(defaults, f.path)) : null;
    const help = def ? [f.help || null, h('span', { class: 'field-default' }, t('Default: {value}', { value: def }))] : f.help;
    const label = h('span', { class: 'row' },
      f.label,
      f.tip ? infoTip(f.tip, { size: 12 }) : null,
      labelExtra,
      overridden ? h('span', { class: 'override-tag', title: t('Changed from the deployment default') }, t('Customized')) : null);
    const el = field({ label, help, control });
    const fieldErr = h('span', { class: 'field-error', role: 'alert' });
    el.append(fieldErr);
    if (f.wide) el.classList.add('field-wide');
    const focus = focusInvalid || (() => {
      const target = control.matches('input, select, textarea') ? control : control.querySelector('input, select, textarea');
      if (target) target.focus();
    });
    entries.push({ f, check, fieldErr, el, focus });
    if (onMounted) requestAnimationFrame(onMounted);
    return el;
  });
  const save = button({ label: t('Save changes'), variant: 'primary' });
  const hasOverrides = resetKeys
    ? resetKeys.some((k) => getPath(overrides, k.split('.')) !== undefined)
    : Object.keys(overrides).length > 0;
  const reset = hasOverrides && editable ? button({ label: t('Reset to defaults'), variant: 'ghost', icon: 'refresh' }) : null;
  save.addEventListener('click', async () => {
    if (!editable) {
      alertPermissionRequired({ action: `${t('Save changes')}: ${title}` });
      return;
    }
    err.className = 'field-error';
    err.textContent = '';
    entries.forEach((e) => { e.fieldErr.className = 'field-error'; e.fieldErr.textContent = ''; });
    if (!Object.keys(values).length) { toast({ title: t('No changes to save'), tone: 'info', timeout: 2500 }); return; }
    const invalid = [];
    entries.forEach((e) => {
      if (!e.check || getPath(values, e.f.path) === undefined) return;
      const msg = e.check();
      if (msg) {
        e.fieldErr.textContent = msg;
        invalid.push(e);
      }
    });
    if (invalid.length) {
      err.textContent = t('Correct the highlighted fields before saving.');
      invalid[0].el.scrollIntoView({ block: 'center' });
      invalid[0].focus();
      return;
    }
    if (section === 'workspace' || section === 'security') {
      const ok = await confirmDialog({ title: t('Apply workspace change'), message: t('Data source and access settings affect every user and every module. Continue?'), confirmLabel: t('Apply') });
      if (!ok) return;
    }
    if (confirm && section !== 'governance' && !(await confirm(values))) return;
    setBusy(save, true, t('Saving'));
    try {
      if (section === 'governance') {
        // The same check as the policy editor: the administrator sees who the change would suspend before it is saved.
        const res = await saveGovernance({ ...values }, { plainConfirm: confirm ? () => confirm(values) : null });
        if (!res) { setBusy(save, false); return; }
      } else {
        await api.post('/api/v1/settings', { section, values });
      }
      toast({ title: t('Settings saved'), tone: 'success' });
      await afterSave(ctx);
    } catch (e) {
      setBusy(save, false);
      // Server validation names the key ("Invalid value for routing.sample_percent: ..."): show it at that field.
      const m = /^Invalid value for (\S+): /.exec((e && e.message) || '');
      const target = m ? entries.find((x) => x.f.path.join('.') === m[1]) : null;
      if (target) {
        showInlineWriteError(target.fieldErr, e);
        target.el.scrollIntoView({ block: 'center' });
      } else {
        showInlineWriteError(err, e);
      }
    }
  });
  if (reset) {
    reset.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('Reset section'), message: t('Customized values in this section will revert to the deployment defaults from config.yaml and environment variables.'), confirmLabel: t('Reset'), tone: 'danger' });
      if (!ok) return;
      try {
        if (section === 'governance') {
          if (!(await saveGovernance(null, { reset: resetKeys || [] }))) return;
        } else {
          await api.post('/api/v1/settings/reset', { section, keys: resetKeys || [] });
        }
        toast({ title: t('Section reset to defaults'), tone: 'success' });
        await afterSave(ctx);
      } catch (e) {
        toast(writeErrorToast(e, t('Reset failed')));
      }
    });
  }
  const c = card({ title, subtitle, bordered: true, cls, body: h('div', { class: 'form-grid' }, intro || null, h('div', { class: 'field-row' }, controls), err) });
  c.bodyEl.classList.add('flush');
  c.append(h('div', { class: 'form-actions' }, extraActions || null, h('span', { class: 'spacer' }), reset, save));
  return c;
}

/** Deployment default of a single-value field as display text; null for lists and tables. */
function defaultText(f, v) {
  if (v === undefined || v === null || ['list', 'words', 'lines', 'textarea', 'prices', 'color'].includes(f.type)) return null;
  if (f.type === 'custom') {
    if (typeof v === 'boolean') return v ? t('On') : t('Off');
    const opt = (f.options || []).find((o) => String(o.value) === String(v));
    return opt ? opt.label : null;
  }
  if (f.type === 'switch') return v ? t('On') : t('Off');
  if (v === '') return f.emptyLabel || null;
  if (f.type === 'select') {
    const opt = (f.options || []).find((o) => String(o.value) === String(v));
    return opt ? opt.label : String(v);
  }
  if (f.type === 'number') return isNum(v) ? fmt.num(v, 6) : String(v);
  return String(v);
}

function numberError(raw, f) {
  const text = String(raw === undefined || raw === null ? '' : raw).trim();
  if (text === '' && f.emptyZero) return '';
  const v = Number(text);
  if (!text || !Number.isFinite(v)) return t('Enter a number.');
  if (f.integer && !Number.isInteger(v)) return t('Enter a whole number.');
  const lo = isNum(f.min) ? f.min : null;
  const hi = isNum(f.max) ? f.max : null;
  if ((lo !== null && v < lo) || (hi !== null && v > hi)) {
    if (lo !== null && hi !== null) return t('Enter a value from {min} to {max}.', { min: fmt.num(lo, 4), max: fmt.num(hi, 4) });
    return lo !== null ? t('Enter a value of at least {min}.', { min: fmt.num(lo, 4) }) : t('Enter a value of at most {max}.', { max: fmt.num(hi, 4) });
  }
  return '';
}

function listError(items, f) {
  if (f.maxItems && items.length > f.maxItems) return t('Enter at most {n} items.', { n: f.maxItems });
  const bad = items.find((x) => !f.itemCheck(x));
  if (bad === undefined) return '';
  return f.itemError ? f.itemError(bad) : t('"{value}" is not valid here.', { value: bad });
}

/**
 * Editor for pricing.model_overrides: one row per model with input, output and cached input prices in USD per
 * 1M tokens. Values are read back exactly as stored; an empty cached price is sent as null (the input price is used).
 */
function priceEditor({ rows, editable, onChange }) {
  const items = [];
  let invalidTarget = null;
  const list = h('div', { class: 'price-rows' });
  const head = h('div', { class: ['price-row', 'price-head'], 'aria-hidden': 'true' },
    h('span', null, t('Model ID')), h('span', null, t('Input')), h('span', null, t('Output')), h('span', null, t('Cached input')), h('span'));
  const empty = h('div', { class: 'price-empty' }, t('No administrator prices. Official prices are used for every model.'));
  const read = (input) => (input.value.trim() === '' ? null : Number(input.value));
  const rowValue = (r) => ({ model: r.model.value.trim().toLowerCase(), input: read(r.input), output: read(r.output), cached: read(r.cached) });
  const isBlank = (x) => !x.model && x.input === null && x.output === null && x.cached === null;
  const collect = () => items.map(rowValue).filter((x) => !isBlank(x));
  const emit = () => onChange(collect());
  const sync = () => {
    empty.hidden = items.length > 0;
    head.hidden = items.length === 0;
  };
  const price = (v, label, placeholder) => textInput({ value: isNum(v) ? String(v) : '', type: 'number', attrs: { min: 0, step: 'any', inputmode: 'decimal', 'aria-label': label, placeholder: placeholder || '', disabled: !editable || null } });
  const addRow = (item = {}) => {
    const row = {
      model: textInput({ value: item.model || '', mono: true, attrs: { 'aria-label': t('Model ID'), placeholder: t('Model ID'), maxlength: 121, spellcheck: 'false', autocomplete: 'off', disabled: !editable || null } }),
      input: price(item.input, t('Input price in USD per 1M tokens')),
      output: price(item.output, t('Output price in USD per 1M tokens')),
      cached: price(item.cached, t('Cached input price in USD per 1M tokens'), t('Same as input')),
    };
    const remove = editable ? button({ icon: 'trash', variant: 'ghost', size: 'sm', title: t('Remove') }) : h('span');
    row.el = h('div', { class: 'price-row' }, row.model, row.input, row.output, row.cached, remove);
    if (editable) {
      remove.addEventListener('click', () => {
        items.splice(items.indexOf(row), 1);
        row.el.remove();
        sync();
        emit();
      });
    }
    [row.model, row.input, row.output, row.cached].forEach((x) => x.addEventListener('input', () => { row.el.classList.remove('invalid'); emit(); }));
    items.push(row);
    list.append(row.el);
    sync();
    return row;
  };
  const validate = () => {
    invalidTarget = null;
    items.forEach((r) => r.el.classList.remove('invalid'));
    const seen = new Set();
    let count = 0;
    for (let i = 0; i < items.length; i += 1) {
      const r = items[i];
      const x = rowValue(r);
      if (isBlank(x)) continue;
      count += 1;
      const n = i + 1;
      const fail = (msg, target) => {
        r.el.classList.add('invalid');
        invalidTarget = target;
        return msg;
      };
      if (!MODEL_KEY_RE.test(x.model)) return fail(t('Row {n}: enter a model ID of lowercase letters, digits, ".", "-" or "_".', { n }), r.model);
      if (seen.has(x.model)) return fail(t('Row {n}: {model} is listed more than once.', { n, model: x.model }), r.model);
      seen.add(x.model);
      if (x.input === null || x.output === null) return fail(t('Row {n}: enter the input and output prices.', { n }), x.input === null ? r.input : r.output);
      if ([x.input, x.output, x.cached].some((v) => v !== null && (!Number.isFinite(v) || v < 0 || v > 1e6))) {
        return fail(t('Row {n}: prices must be between 0 and 1,000,000.', { n }), r.input);
      }
    }
    return count > 100 ? t('Enter at most {n} models.', { n: 100 }) : '';
  };
  (rows || []).forEach((item) => addRow(item));
  sync();
  const addBtn = editable ? button({ label: t('Add model price'), icon: 'plus', size: 'sm', onClick: () => addRow().model.focus() }) : null;
  return {
    el: h('div', { class: 'price-editor' }, head, list, empty, addBtn ? h('div', null, addBtn) : null),
    validate,
    focusInvalid: () => { if (invalidTarget) invalidTarget.focus(); },
    /** Shows the row of a model (added when missing, for links from Cost & FinOps) and focuses its input price. */
    reveal: (model) => {
      const existing = items.find((r) => r.model.value.trim().toLowerCase() === model);
      const row = existing || addRow({ model });
      if (!existing) emit();
      row.el.scrollIntoView({ block: 'center' });
      row.input.focus();
    },
  };
}

async function afterSave(ctx) {
  try { await ctx.reloadBootstrap(); } catch (e) { /* shell keeps previous state */ }
  ctx.rerender();
}

/* ------------------------------------------------------------------ tabs */

function general(ctx, panel, data, editable) {
  panel.append(sectionForm(ctx, {
    title: t('Product'), subtitle: t('White-label name shown in the navigation, browser title and exports.'), section: 'product', data, editable,
    fields: [
      { path: ['name'], label: t('Product name'), maxlength: 60 },
      { path: ['tagline'], label: t('Tagline'), maxlength: 140 },
    ],
  }));
  panel.append(sectionForm(ctx, {
    title: t('Branding'), subtitle: t('Customer identity and visual defaults.'), section: 'branding', data, editable,
    fields: [
      { path: ['organization_name'], label: t('Organization name'), maxlength: 80 },
      { path: ['logo_url'], label: t('Logo URL'), help: t('HTTPS URL or /assets/ path. Leave empty to use the generated monogram.'), mono: true, placeholder: 'https://', check: (v) => (!v || safeImageUrl(v) ? '' : t('Enter an https URL or a /assets/ path, or leave it empty.')) },
      { path: ['accent_color'], label: t('Accent color'), type: 'color' },
      { path: ['default_locale'], label: t('Default language'), type: 'select', options: [{ value: 'en', label: 'English' }, { value: 'ko', label: '\ud55c\uad6d\uc5b4' }] },
      { path: ['default_theme'], label: t('Default theme'), type: 'select', options: [{ value: 'system', label: t('System') }, { value: 'light', label: t('Light') }, { value: 'dark', label: t('Dark') }] },
    ],
  }));
}

function workspace(ctx, panel, data, editable) {
  const testHost = h('div');
  const testBtn = button({ label: t('Test connections'), icon: 'activity' });
  testBtn.addEventListener('click', async () => {
    setBusy(testBtn, true, t('Testing'));
    try {
      const res = await api.get('/api/v1/health', { refresh: 1 });
      mount(testHost, h('div', { class: 'checklist' }, (res.data.checks || []).map((c) => h('div', { class: 'check-item' },
        statusBadge(c.status, { size: 'sm' }), h('div', { class: 'ci-text' }, h('div', null, t(c.label || c.id)), c.detail ? h('div', { class: 'ci-sub' }, serverText(c.detail)) : null),
        isNum(c.latencyMs) ? h('span', { class: 'muted tabular' }, fmt.duration(c.latencyMs)) : null))));
      if (ctx.refreshHealth) ctx.refreshHealth();
    } catch (e) {
      mount(testHost, banner({ tone: 'danger', title: t('Health check failed'), text: errorText(e) }));
    } finally {
      setBusy(testBtn, false);
    }
  });
  const scopeCardEl = scopeCard(ctx, data, editable);
  panel.append(scopeCardEl);
  panel.append(scopeProjectsCard(ctx, data, {
    onLoaded: (projects) => {
      if (scopeCardEl && typeof scopeCardEl.hydrateNames === 'function') scopeCardEl.hydrateNames(projects);
    },
  }));
  panel.append(sectionForm(ctx, {
    title: t('Google Cloud workspace'), subtitle: t('The project and datasets the control plane reads from.'), section: 'workspace', data, editable,
    extraActions: testBtn,
    // The scope keys (projects, folders, organization, audit project) have their own card and reset button above.
    resetKeys: ['project_id', 'quota_project_id', 'audit_dataset', 'timezone', 'default_range_days', 'billing', 'discovery_engine_locations', 'agent_engine_regions', 'telemetry_datasets'],
    fields: [
      { path: ['project_id'], label: t('Project ID'), mono: true },
      { path: ['quota_project_id'], label: t('Quota project'), help: t('Project billed for API quota. Empty uses the workspace project.'), mono: true },
      { path: ['audit_dataset'], label: t('Audit log dataset'), help: t('BigQuery dataset receiving the Log Router sink.'), mono: true },
      { path: ['timezone'], label: t('Reporting timezone'), type: 'timezone' },
      { path: ['default_range_days'], label: t('Default range (days)'), type: 'select', numeric: true, options: [7, 14, 30, 90].map((n) => ({ value: String(n), label: String(n) })) },
      { path: ['billing', 'project_id'], label: t('Billing export project'), help: t('Empty uses the workspace project.'), mono: true },
      { path: ['billing', 'dataset'], label: t('Billing export dataset'), mono: true },
      { path: ['billing', 'table'], label: t('Billing export table'), help: t('Detailed (resource-level) export table, gcp_billing_export_resource_v1_...'), mono: true },
      { path: ['billing', 'account_id'], label: t('Billing account ID'), mono: true },
      { path: ['discovery_engine_locations'], label: t('Gemini Enterprise locations'), type: 'list', mono: true, help: t('Comma separated, for example global, us, eu.') },
      { path: ['agent_engine_regions'], label: t('Agent Engine regions'), type: 'list', mono: true, help: t('Comma separated, for example us-central1, asia-northeast3.') },
      { path: ['telemetry_datasets'], label: t('Additional telemetry datasets'), type: 'list', mono: true, help: t('Scanned for new telemetry sources in addition to the audit dataset.') },
    ],
  }));
  panel.append(card({ title: t('Connection test'), subtitle: t('Runs every data source health check against the saved configuration.'), body: testHost }));
  mount(testHost, h('p', { class: 'muted' }, t('Select Test connections to verify access to BigQuery, Discovery Engine, Agent Engine, Cloud Monitoring, Cloud Logging and IAM.')));
}

/* ------------------------------------------------------------------ workspace scope */

const SCOPE_TYPES = ['projects', 'folder', 'organization'];
const SCOPE_KEYS = ['scope_type', 'scope_ids', 'projects', 'scan_all_projects', 'scope_max_projects', 'scope_filter', 'audit_project'];
const PROJECT_ID_RE = /^[a-z][a-z0-9-]{4,61}[a-z0-9]$/;
const MAX_SCOPE_IDS = 20;
const MAX_LINKED_PROJECTS = 500;
const SOURCE_ORDER = {
  hub: 0, primary: 0, pinned: 1, configured: 1, scope: 2, discovered: 3, auto_discovered: 3,
};

/** Project id as the settings accept it (domain-scoped ids such as example.com:project included). */
function isProjectId(v) {
  const s = String(v || '');
  return s.length <= 100 && (PROJECT_ID_RE.test(s) || (s.includes(':') && /^[a-z0-9.:-]+$/.test(s)));
}

/** Numeric folder or organization id from "123", "folders/123" or "organizations/123"; null otherwise. */
function scopeNumber(v) {
  const m = /^(?:folders\/|organizations\/)?([0-9]{1,30})$/.exec(String(v === undefined || v === null ? '' : v).trim());
  return m ? m[1] : null;
}

function sameList(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function scopeResource(kind, id) {
  return `${kind === 'organization' ? 'organizations' : 'folders'}/${id}`;
}

function scopeTypeName(type) {
  if (type === 'folder') return t('Folder');
  if (type === 'organization') return t('Organization');
  return t('Projects');
}

function scopeTypeHelp(type) {
  if (type === 'folder') return t('Automatically includes every active project under the selected folders (nested folders included).');
  if (type === 'organization') return t('Automatically includes every active project in the selected organization.');
  return t('Auto-discovers every active GCP project the service account can access, starting from the Hub project. Pin extra projects manually if needed.');
}

/**
 * Hub-centric Workspace Scope: automatic permission-based discovery (Hub + auto-discovered projects,
 * or Folder / Organization scope), with manual project pinning as a secondary action and the
 * optional Central audit project override tucked inside a collapsed Advanced disclosure.
 */
function scopeCard(ctx, data, editable) {
  const eff = getPath(data.effective, ['workspace']) || {};
  const overrides = getPath(data.overrides, ['workspace']) || {};
  const primary = typeof eff.project_id === 'string' ? eff.project_id : '';
  const saved = {
    type: SCOPE_TYPES.includes(eff.scope_type) ? eff.scope_type : 'projects',
    ids: (Array.isArray(eff.scope_ids) ? eff.scope_ids : []).map(scopeNumber).filter(Boolean),
    projects: (Array.isArray(eff.projects) ? eff.projects : []).map((p) => String(p).toLowerCase()),
    scanAll: Boolean(eff.scan_all_projects),
    max: isNum(eff.scope_max_projects) ? eff.scope_max_projects : 500,
    filter: eff.scope_filter === 'none' ? 'none' : 'gemini_enterprise',
    audit: typeof eff.audit_project === 'string' ? eff.audit_project : '',
  };
  // Folder and organization picks are kept apart, so switching the type back and forth loses nothing.
  const state = {
    type: saved.type,
    ids: { folder: saved.type === 'folder' ? [...saved.ids] : [], organization: saved.type === 'organization' ? [...saved.ids] : [] },
    projects: [...saved.projects],
    scanAll: saved.scanAll,
    filter: saved.filter,
  };
  const names = new Map();
  const wsBoot = (store.boot && store.boot.workspace) || {};
  (Array.isArray(wsBoot.projectDetails) ? wsBoot.projectDetails : []).forEach((d) => {
    const disp = d && (d.displayName || d.name);
    if (d && d.id && disp) names.set(String(d.id), String(disp));
  });
  const looked = new Set();

  const err = h('div', { class: 'field-error', role: 'alert' });
  const typeHelp = h('span');
  const bodyHost = h('div', { class: 'stack' });
  const maxIn = textInput({ value: String(saved.max), type: 'number', attrs: { min: 1, max: 5000, step: 1, inputmode: 'numeric', disabled: !editable || null } });
  const filterSel = selectInput([
    { value: 'gemini_enterprise', label: t('Only projects with Gemini Enterprise (recommended)') },
    { value: 'none', label: t('Every active project') },
  ], state.filter, (v) => { state.filter = v; }, { disabled: !editable || null });
  const scanSwitch = switchInput({
    checked: state.scanAll,
    disabled: !editable,
    label: t('Auto-discover all visible projects'),
    onChange: (v) => { state.scanAll = v; renderBody(); },
  });
  const auditIn = textInput({ value: saved.audit, mono: true, attrs: { placeholder: t('Empty: use per-project or hub audit dataset'), maxlength: 100, spellcheck: 'false', autocomplete: 'off', disabled: !editable || null } });
  const auditPick = editable ? button({
    label: t('Choose'), icon: 'search', size: 'sm',
    onClick: () => openScopePicker({
      kind: 'project', single: true,
      onDone: (items) => {
        const it = items[0];
        if (!it) return;
        auditIn.value = it.id;
        if (it.name) names.set(it.id, it.name);
      },
    }),
  }) : null;

  // Names of chosen folders and organizations come from the candidate list (administrators only).
  const lookupNames = (kind) => {
    if (!editable || looked.has(kind) || !state.ids[kind].length) return;
    looked.add(kind);
    api.get('/api/v1/scope/candidates', { kind }, { signal: ctx.signal }).then((res) => {
      const items = res.data && Array.isArray(res.data.items) ? res.data.items : [];
      let found = false;
      items.forEach((it) => {
        const id = scopeNumber(it && it.id);
        const disp = it && (it.displayName || it.name);
        if (id && disp && !names.has(id)) {
          names.set(id, String(disp));
          found = true;
        }
      });
      if (found && !ctx.signal.aborted && state.type === kind) renderBody();
    }).catch(() => { /* ids are shown without names */ });
  };

  const removeButton = (label, onClick) => (editable ? button({ icon: 'trash', variant: 'ghost', size: 'sm', title: label, onClick }) : null);

  const projectsBlock = () => {
    const rows = state.projects.map((id) => ({ id, displayName: names.get(id) || '' }));
    const add = editable ? button({
      label: t('Pin project'), icon: 'plus', size: 'sm',
      onClick: () => openScopePicker({
        kind: 'project', taken: [primary, ...state.projects], max: MAX_LINKED_PROJECTS - state.projects.length,
        onDone: (items) => {
          items.forEach((it) => {
            if (!state.projects.includes(it.id)) state.projects.push(it.id);
            if (it.name) names.set(it.id, it.name);
          });
          renderBody();
        },
      }),
    }) : null;
    const hubDisplay = primary ? names.get(primary) : '';
    const autoStrip = h('div', { class: 'ws-scope-summary' },
      h('div', { class: 'ws-scope-facts' },
        h('div', { class: 'ws-scope-fact' },
          h('span', { class: 'ws-scope-fact-label' }, t('Hub project')),
          h('span', { class: 'ws-scope-fact-value' },
            h('span', { class: 'cell-mono' }, primary || DASH),
            hubDisplay && hubDisplay !== primary ? h('span', { class: 'cell-sub' }, hubDisplay) : null)),
        h('div', { class: 'ws-scope-fact' },
          h('span', { class: 'ws-scope-fact-label' }, t('Auto-discovery')),
          h('span', { class: 'ws-scope-fact-value' },
            state.scanAll
              ? badge(t('Automatic (IAM permissions)'), 'success', { size: 'sm', dot: true })
              : badge(t('Hub & pinned only'), 'neutral', { size: 'sm' })))),
      h('div', { class: 'row' },
        h('span', { class: 'cell-main' }, t('Auto-discover all visible projects')),
        scanSwitch,
        infoTip(t('When enabled, every active GCP project accessible to the service account is discovered automatically without manual configuration.'))));

    const table = rows.length ? dataTable({
      columns: [
        { key: 'id', label: t('Project ID'), render: (r) => h('span', { class: 'cell-mono fw-600' }, r.id) },
        {
          key: 'displayName', label: t('Display name'),
          render: (r) => (r.displayName ? h('span', null, r.displayName) : h('span', { class: 'text-muted' }, DASH)),
        },
        {
          key: 'actions', label: '', actions: true, align: 'right',
          render: (r) => removeButton(t('Unpin {id}', { id: r.id }), () => {
            state.projects = state.projects.filter((p) => p !== r.id);
            renderBody();
          }),
        },
      ],
      rows, pageSize: 8, searchable: rows.length > 8,
    }) : null;

    return h('div', { class: 'stack' },
      autoStrip,
      h('div', { class: 'stack-sm' },
        h('div', { class: 'ws-scope-pin-head' },
          h('div', { class: 'row' },
            h('span', { class: 'field-label' }, t('Pinned projects ({n})', { n: fmt.int(rows.length) })),
            infoTip(t('Optional manual pins always scanned alongside the Hub and auto-discovered projects. Useful for projects outside automatic discovery.'))),
          add),
        table || h('p', { class: 'cell-sub' }, state.scanAll
          ? t('No manual pins. All visible projects are included automatically.')
          : (primary ? t('No pinned projects. Only the Hub project {id} is scanned.', { id: primary }) : t('No pinned projects yet.')))));
  };

  const idsBlock = (kind) => {
    const rows = state.ids[kind].map((id) => ({ id, name: names.get(id) || '' }));
    const add = editable ? button({
      label: kind === 'folder' ? t('Add folders') : t('Add organizations'), icon: kind === 'folder' ? 'folder' : 'globe', size: 'sm',
      onClick: () => openScopePicker({
        kind, taken: state.ids[kind], max: MAX_SCOPE_IDS - state.ids[kind].length,
        onDone: (items) => {
          items.forEach((it) => {
            if (!state.ids[kind].includes(it.id)) state.ids[kind].push(it.id);
            if (it.name) names.set(it.id, it.name);
          });
          renderBody();
        },
      }),
    }) : null;
    const table = dataTable({
      columns: [
        { key: 'name', label: t('Name'), render: (r) => (r.name ? h('span', { class: 'fw-600' }, r.name) : h('span', { class: 'text-muted' }, t('Name not loaded'))) },
        { key: 'id', label: t('Resource'), render: (r) => h('span', { class: 'cell-mono' }, scopeResource(kind, r.id)) },
        {
          key: 'actions', label: '', actions: true, align: 'right',
          render: (r) => removeButton(t('Remove {id}', { id: scopeResource(kind, r.id) }), () => {
            state.ids[kind] = state.ids[kind].filter((x) => x !== r.id);
            renderBody();
          }),
        },
      ],
      rows, pageSize: 8, searchable: rows.length > 8,
      emptyText: kind === 'folder' ? t('No folder chosen yet.') : t('No organization chosen yet.'),
    });
    return h('div', { class: 'stack' },
      field({
        label: h('span', { class: 'row' },
          kind === 'folder' ? t('Folders ({n})', { n: fmt.int(rows.length) }) : t('Organizations ({n})', { n: fmt.int(rows.length) }),
          infoTip(t('Up to {n}. The service account needs Browser (roles/browser) on each of them to list their projects.', { n: MAX_SCOPE_IDS }), { size: 12 })),
        control: h('div', { class: 'stack-sm' }, table, add ? h('div', null, add) : null),
      }),
      h('div', { class: 'field-row' },
        field({
          label: h('span', { class: 'row' }, t('Maximum projects'), infoTip(t('Discovery stops at this many projects (1 to 5,000). The list below says when it was cut short.'), { size: 12 })),
          control: maxIn,
        }),
        field({
          label: h('span', { class: 'row' }, t('Projects to keep'), infoTip(t('Gemini Enterprise only keeps projects that have a Gemini Enterprise subscription (license configurations in a Gemini Enterprise location). A project whose subscription cannot be read is kept and marked unknown.'), { size: 12 })),
          control: filterSel,
        })));
  };

  const renderBody = () => {
    typeHelp.textContent = scopeTypeHelp(state.type);
    mount(bodyHost, state.type === 'projects' ? projectsBlock() : idsBlock(state.type));
    if (state.type !== 'projects') lookupNames(state.type);
  };

  const typeControl = editable
    ? segmented(SCOPE_TYPES.map((v) => ({ value: v, label: scopeTypeName(v) })), state.type, (v) => {
      state.type = v;
      err.textContent = '';
      renderBody();
    }, { label: t('Scope type') })
    : h('div', null, badge(scopeTypeName(state.type), 'info'));

  const save = button({ label: t('Save scope'), variant: 'primary' });
  save.addEventListener('click', async () => {
    if (!editable) {
      alertPermissionRequired({ action: `${t('Save changes')}: ${t('Workspace scope')}` });
      return;
    }
    err.textContent = '';
    const values = {};
    if (state.type !== saved.type) values.scope_type = state.type;
    if (state.type !== 'projects') {
      const ids = state.ids[state.type];
      if (!ids.length) {
        err.textContent = state.type === 'folder'
          ? t('Choose at least one folder, or switch the scope type to Projects.')
          : t('Choose an organization, or switch the scope type to Projects.');
        return;
      }
      if (ids.length > MAX_SCOPE_IDS) {
        err.textContent = t('Choose at most {n} folders or organizations.', { n: MAX_SCOPE_IDS });
        return;
      }
      if (!sameList(ids, saved.ids)) values.scope_ids = ids;
      const raw = maxIn.value.trim();
      const max = Number(raw);
      if (!raw || !Number.isInteger(max) || max < 1 || max > 5000) {
        err.textContent = t('Enter a whole number of projects from 1 to 5,000.');
        maxIn.focus();
        return;
      }
      if (max !== saved.max) values.scope_max_projects = max;
      if (state.filter !== saved.filter) values.scope_filter = state.filter;
    }
    if (state.projects.length > MAX_LINKED_PROJECTS) {
      err.textContent = t('Link at most {n} projects.', { n: MAX_LINKED_PROJECTS });
      return;
    }
    if (!sameList(state.projects, saved.projects)) values.projects = state.projects;
    if (state.scanAll !== saved.scanAll) values.scan_all_projects = state.scanAll;
    const audit = auditIn.value.trim().toLowerCase();
    if (audit && !isProjectId(audit)) {
      err.textContent = t('"{value}" is not a valid project ID.', { value: audit });
      auditIn.focus();
      return;
    }
    if (audit !== saved.audit) values.audit_project = audit;
    if (!Object.keys(values).length) { toast({ title: t('No changes to save'), tone: 'info', timeout: 2500 }); return; }
    const ok = await confirmDialog({ title: t('Apply workspace change'), message: t('Data source and access settings affect every user and every module. Continue?'), confirmLabel: t('Apply') });
    if (!ok) return;
    setBusy(save, true, t('Saving'));
    try {
      await api.post('/api/v1/settings', { section: 'workspace', values });
      toast({
        title: t('Settings saved'),
        text: state.type === 'projects' ? null : t('Projects in the scope are discovered in the background, so the list below can take a minute to fill.'),
        tone: 'success', timeout: 6000,
      });
      await afterSave(ctx);
    } catch (e) {
      setBusy(save, false);
      showInlineWriteError(err, e);
    }
  });
  const reset = editable && SCOPE_KEYS.some((k) => overrides[k] !== undefined) ? button({ label: t('Reset to defaults'), variant: 'ghost', icon: 'refresh' }) : null;
  if (reset) {
    reset.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('Reset section'), message: t('Customized values in this section will revert to the deployment defaults from config.yaml and environment variables.'), confirmLabel: t('Reset'), tone: 'danger' });
      if (!ok) return;
      try {
        await api.post('/api/v1/settings/reset', { section: 'workspace', keys: SCOPE_KEYS });
        toast({ title: t('Section reset to defaults'), tone: 'success' });
        await afterSave(ctx);
      } catch (e) {
        toast(writeErrorToast(e, t('Reset failed')));
      }
    });
  }
  const hasCustomAudit = Boolean(saved.audit && saved.audit !== primary);
  const auditDisclosure = h('details', { class: ['period-advanced', 'ws-scope-disclosure'], open: hasCustomAudit ? true : null },
    h('summary', { class: 'period-advanced-summary' },
      t('Advanced audit log override'),
      hasCustomAudit ? ' ' : null,
      hasCustomAudit ? badge(saved.audit, 'info', { size: 'sm' }) : null),
    h('div', { class: 'period-advanced-body' },
      field({
        label: h('span', { class: 'row' },
          t('Central audit project'),
          infoTip(t('Only set this if an organization or folder aggregated log sink routes audit logs into a dedicated project different from the Hub.'), { size: 12 })),
        control: h('div', { class: 'input-group' }, auditIn, auditPick),
      })));
  const c = card({
    title: t('Workspace scope'),
    subtitle: t('Automatic discovery of Google Cloud projects covered by governance, telemetry, and caps.'),
    bordered: true,
    body: h('div', { class: 'form-grid' },
      field({ label: t('Scope type'), help: typeHelp, control: typeControl }),
      bodyHost,
      auditDisclosure,
      err),
  });
  c.bodyEl.classList.add('flush');
  c.append(h('div', { class: 'form-actions' }, h('span', { class: 'spacer' }), reset, save));
  c.hydrateNames = (projects) => {
    let changed = false;
    (Array.isArray(projects) ? projects : []).forEach((p) => {
      const disp = p && (p.displayName || p.name);
      if (p && p.id && disp && names.get(String(p.id)) !== String(disp)) {
        names.set(String(p.id), String(disp));
        changed = true;
      }
    });
    if (changed && state.type === 'projects') renderBody();
  };
  renderBody();
  return c;
}

/**
 * Searchable picker over GET /api/v1/scope/candidates (administrators). kind: project, folder or organization.
 * onDone receives [{ id, name }]: project ids, or numeric folder / organization ids, never one of `taken`.
 * IDs can also be typed, for projects the service account cannot list.
 */
function openScopePicker({ kind, single = false, taken = [], max = Infinity, onDone }) {
  const takenSet = new Set(taken.filter(Boolean));
  const picked = new Map();
  const group = `scope-pick-${Math.random().toString(36).slice(2, 8)}`;
  let seq = 0;
  let controller = null;
  let title = t('Add projects');
  let subtitle = t('Projects that the dashboard service account can see. Search by project ID or name.');
  if (kind === 'project' && single) title = t('Choose the central audit project');
  if (kind === 'folder') {
    title = t('Add folders');
    subtitle = t('Folders that the dashboard service account can see. Search by folder name or ID.');
  }
  if (kind === 'organization') {
    title = t('Add organizations');
    subtitle = t('Organizations that the dashboard service account can see.');
  }
  const normalize = (raw) => {
    if (kind !== 'project') return scopeNumber(raw);
    const id = String(raw === undefined || raw === null ? '' : raw).trim().toLowerCase();
    return isProjectId(id) ? id : null;
  };
  const list = h('div', { class: 'wb-pick-list', role: single ? 'radiogroup' : 'group', 'aria-label': title });
  const status = h('div');
  const count = h('span', { class: 'muted' });
  const err = h('div', { class: 'field-error', role: 'alert' });
  const search = textInput({ type: 'search', placeholder: t('Name or ID'), attrs: { autocomplete: 'off', spellcheck: 'false', maxlength: 100 } });
  const manual = textInput({ mono: true, placeholder: kind === 'project' ? 'project-a, project-b' : '123456789012', attrs: { autocomplete: 'off', spellcheck: 'false', maxlength: 2000 } });
  const syncCount = () => { count.textContent = picked.size ? t('{n} selected', { n: fmt.int(picked.size) }) : ''; };

  const renderItems = (items, truncated) => {
    const nodes = items.map((raw) => {
      const id = normalize(raw && raw.id);
      if (!id) return null;
      const name = raw.name ? String(raw.name) : id;
      const added = !single && takenSet.has(id);
      const input = h('input', { type: single ? 'radio' : 'checkbox', name: group, value: id, checked: added || picked.has(id), disabled: added || null });
      input.addEventListener('change', () => {
        if (single) picked.clear();
        if (input.checked) picked.set(id, name);
        else picked.delete(id);
        syncCount();
      });
      const what = [kind === 'project' ? id : scopeResource(kind, id), raw.parent ? t('in {parent}', { parent: String(raw.parent) }) : null].filter(Boolean).join(' \u00b7 ');
      return h('label', { class: 'wb-pick' }, input, h('span', { class: 'wb-pick-text' },
        h('span', { class: 'wb-pick-name' }, name, added ? badge(t('Already added'), 'neutral', { size: 'sm' }) : null),
        h('span', { class: 'wb-pick-what' }, what)));
    }).filter(Boolean);
    mount(list, nodes.length ? nodes : emptyState({ icon: 'search', compact: true, title: t('Nothing found'), body: t('Try another name or ID, or enter IDs below.') }));
    mount(status, truncated ? h('span', { class: 'field-help' }, t('More results exist. Type part of a name or ID to narrow the list.')) : null);
  };

  const loadItems = async (query) => {
    seq += 1;
    const mine = seq;
    if (controller) controller.abort();
    controller = new AbortController();
    mount(list, skeleton('lines'));
    mount(status);
    try {
      const res = await api.get('/api/v1/scope/candidates', { kind, query: query || null }, { signal: controller.signal });
      if (mine !== seq) return;
      const d = res.data || {};
      renderItems(Array.isArray(d.items) ? d.items : [], Boolean(d.truncated));
    } catch (e) {
      if (isAbort(e) || mine !== seq) return;
      mount(list);
      mount(status, banner({ tone: 'warning', title: t('The list could not be loaded'), text: `${errorText(e)} ${t('You can still enter IDs below.')}` }));
    }
  };

  const done = button({ label: single ? t('Use selected') : t('Add selected'), icon: 'check', variant: 'primary' });
  const cancel = button({ label: t('Cancel') });
  const m = openModal({
    title,
    subtitle,
    wide: true,
    body: (el) => append(el, [
      field({ label: t('Search'), control: search }),
      list,
      status,
      field({ label: kind === 'project' ? t('Or enter project IDs') : t('Or enter numeric IDs'), help: t('Separate several IDs with commas or spaces.'), control: manual }),
      err]),
    footer: (el) => append(el, [count, h('span', { class: 'spacer' }), cancel, done]),
    onClose: () => { if (controller) controller.abort(); },
  });
  cancel.addEventListener('click', () => m.close());
  done.addEventListener('click', () => {
    err.textContent = '';
    const out = new Map(picked);
    const typed = String(manual.value || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
    for (const raw of typed) {
      const id = normalize(raw);
      if (!id) {
        err.textContent = kind === 'project'
          ? t('"{value}" is not a valid project ID.', { value: raw })
          : t('"{value}" is not a numeric folder or organization ID.', { value: raw });
        manual.focus();
        return;
      }
      if (!out.has(id)) out.set(id, '');
    }
    if (!single) takenSet.forEach((id) => out.delete(id));
    if (!out.size) { err.textContent = t('Select at least one item, or enter an ID.'); return; }
    if (single && out.size > 1) { err.textContent = t('Choose one project.'); return; }
    if (out.size > max) { err.textContent = t('You can add at most {n} more.', { n: fmt.int(Math.max(0, max)) }); return; }
    m.close();
    onDone([...out.entries()].map(([id, name]) => ({ id, name })));
  });
  search.addEventListener('input', debounce(() => loadItems(search.value.trim()), 300));
  search.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      loadItems(search.value.trim());
    }
  });
  loadItems('');
  setTimeout(() => search.focus(), 30);
}

function scopeSourceBadge(s) {
  if (s === 'hub' || s === 'primary') return badge(t('Hub'), 'info', { size: 'sm' });
  if (s === 'pinned' || s === 'configured') return badge(t('Pinned'), 'accent', { size: 'sm' });
  if (s === 'scope') return badge(t('In scope'), 'success', { size: 'sm' });
  return badge(t('Auto-discovered'), 'success', { size: 'sm' });
}

function capsManagedBadge(v) {
  if (v === true) return badge(t('Tracked'), 'success', { size: 'sm', dot: true });
  if (v === false) {
    return badge(t('Not tracked'), 'warning', {
      size: 'sm',
      dot: true,
      title: t('Caps API lacks IAM read access or does not track this project — usage here is excluded from multi-project caps.'),
    });
  }
  return h('span', { class: 'text-muted' }, DASH);
}

function geBadge(ge) {
  if (ge === true) return badge(t('Subscribed'), 'success', { size: 'sm' });
  if (ge === false) return badge(t('No subscription'), 'neutral', { size: 'sm' });
  return badge(t('Unknown'), 'warning', { size: 'sm', title: t('The Gemini Enterprise subscription of this project could not be read, so the project is kept.') });
}

function labelsCell(r) {
  if (r.restricted && !r.labels) return h('span', { class: 'text-muted' }, t('Restricted'));
  const labels = r.labels && typeof r.labels === 'object' && !Array.isArray(r.labels) ? Object.entries(r.labels) : [];
  return listCell(labels.map(([k, v]) => (v ? `${k}=${v}` : k)), { mono: true });
}

function scopeSummary(d) {
  const type = SCOPE_TYPES.includes(d.scopeType) ? d.scopeType : 'projects';
  const ids = Array.isArray(d.scopeIds) ? d.scopeIds.join(', ') : '';
  const parts = [];
  if (type === 'folder') parts.push(t('Folders: {ids}', { ids: ids || DASH }));
  else if (type === 'organization') parts.push(t('Organization: {ids}', { ids: ids || DASH }));
  else parts.push(d.scanAllProjects ? t('Hub + auto-discovery') : t('Hub & pinned projects'));
  if (type !== 'projects') {
    parts.push(d.filter === 'none' ? t('Every active project') : t('Gemini Enterprise projects only'));
    if (isNum(d.maxProjects)) parts.push(t('At most {n} projects', { n: fmt.int(d.maxProjects) }));
  }
  if (d.auditProject) parts.push(t('Audit override: {id}', { id: d.auditProject }));
  return parts.join(' \u00b7 ');
}

/** The projects the saved scope covers now (GET /api/v1/scope/projects); the bootstrap list when that fails. */
function scopeProjectsCard(ctx, data, { onLoaded } = {}) {
  const primary = getPath(data.effective, ['workspace', 'project_id']) || 'PROJECT_ID';
  const host = h('div', null, skeleton('table'));
  const c = card({
    title: t('Active workspace projects ({n})', { n: DASH }),
    subtitle: t('Unified view of Hub, auto-discovered, and pinned GCP projects scanned across all modules.'),
    flush: true,
    body: host,
  });
  const titleEl = c.querySelector('.card-title');
  const show = (d, warnings, problem) => {
    const rows = (Array.isArray(d.projects) ? d.projects : []).filter((p) => p && p.id);
    if (onLoaded) onLoaded(rows);
    const type = SCOPE_TYPES.includes(d.scopeType) ? d.scopeType : 'projects';
    const counts = d.counts || {};
    const geColumn = type !== 'projects' && d.filter !== 'none';
    const hasCapsManaged = rows.some((r) => typeof r.capsManaged === 'boolean');
    const capsCov = d.capsCoverage && typeof d.capsCoverage === 'object' ? d.capsCoverage : null;
    if (titleEl) {
      titleEl.textContent = t('Active workspace projects ({n})', { n: fmt.int(rows.length) });
      titleEl.title = titleEl.textContent;
    }
    const truncatedNotice = warnings.some((w) => w && w.code === 'truncated');
    const geCount = isNum(counts.ge) ? counts.ge : rows.filter((r) => r.ge === true).length;
    const capsPill = capsCov && capsCov.known
      ? badge(
        t('{managed}/{total} tracked by Caps API', {
          managed: fmt.int(capsCov.managedCount || 0),
          total: fmt.int(capsCov.totalProjects || rows.length),
        }),
        (capsCov.unmanagedCount || 0) > 0 ? 'warning' : 'success',
        { size: 'sm', dot: true },
      )
      : null;
    const admin = isAdmin();
    const capsBoot = (store.boot && store.boot.capsApi) || {};
    const unmanagedList = capsCov && capsCov.known && Array.isArray(capsCov.unmanagedProjects) ? capsCov.unmanagedProjects : [];
    const unmanagedCount = capsCov && capsCov.known ? (capsCov.unmanagedCount || 0) : 0;
    const showCapsControl = Boolean((capsCov && capsCov.known) || capsBoot.configured);
    const capsControlRow = showCapsControl ? (() => {
      const desc = unmanagedCount > 0
        ? t('Connect uncovered projects to Caps API IAM or exclude temporary test projects from workspace scans.')
        : (capsCov && capsCov.known
          ? t('All {n} active workspace projects are covered by Caps API.', { n: fmt.int(capsCov.totalProjects || rows.length) })
          : t('Connect uncovered projects to Caps API IAM or exclude temporary test projects from workspace scans.'));
      const rowEl = h('div', { class: 'ws-scope-summary' },
        h('div', { class: 'stack-sm' },
          h('div', { class: 'row wrap' },
            icon('sliders', { size: 14 }),
            h('span', { class: 'fw-600' }, t('Caps API multi-project management (Connect / Exclude)')),
            capsPill,
            unmanagedCount > 0 ? badge(t('{n} project(s) not tracked by Caps API', { n: fmt.int(unmanagedCount) }), 'warning', { size: 'sm', dot: true }) : null),
          h('span', { class: 'cell-sub' }, desc),
          unmanagedList.length ? h('div', { class: 'chips' }, ...unmanagedList.map((pid) => chip(pid))) : null),
        admin ? button({
          label: t('Connect / Exclude'),
          icon: 'sliders',
          size: 'sm',
          variant: unmanagedCount > 0 ? 'primary' : 'secondary',
          onClick: () => openCapsOnboardingModal(ctx, {
            projects: unmanagedList,
            onChanged: () => afterSave(ctx),
          }),
        }) : null);
      if (unmanagedCount > 0) {
        rowEl.style.setProperty('border-color', 'var(--warning-border)');
        rowEl.style.setProperty('background', 'var(--warning-bg)');
      }
      return rowEl;
    })() : null;

    const toggleExclude = async (btn, pid, excludedFlag) => {
      if (!requireAdmin(excludedFlag ? t('Exclude project') : t('Restore project'))) return;
      setBusy(btn, true, excludedFlag ? t('Excluding') : t('Restoring'));
      try {
        await api.post('/api/v1/scope/projects/exclude', { project: pid, excluded: excludedFlag });
        toast({
          title: excludedFlag ? t('Project excluded from scan') : t('Project restored to scan'),
          text: pid,
          tone: 'success',
        });
        await afterSave(ctx);
      } catch (err) {
        toast({ title: t('Could not update project scope'), text: errorText(err), tone: 'danger', timeout: 7000 });
        setBusy(btn, false);
      }
    };

    const excludedRows = (Array.isArray(d.excludedProjects) ? d.excludedProjects : []).filter((p) => p && p.id);
    const excludedStrip = excludedRows.length ? h('div', { class: 'ws-excluded-strip' },
      h('div', { class: 'ws-excluded-head' },
        icon('eye-off', { size: 14 }),
        h('span', { class: 'fw-600' }, t('Excluded projects ({n})', { n: fmt.int(excludedRows.length) })),
        h('span', { class: 'cell-sub' }, t('Hidden from workspace scans, dashboards and cap coverage warnings.'))),
      h('div', { class: 'ws-excluded-chips' }, ...excludedRows.map((p) => {
        const disp = p.displayName && p.displayName !== p.id ? ` (${p.displayName})` : '';
        const restoreBtn = admin ? button({
          label: t('Restore'),
          size: 'sm',
          variant: 'ghost',
          title: t('Include {id} in workspace scan again', { id: p.id }),
        }) : null;
        if (restoreBtn) restoreBtn.addEventListener('click', () => toggleExclude(restoreBtn, p.id, false));
        return h('div', { class: 'ws-excluded-chip' },
          h('span', { class: 'cell-mono' }, `${p.id}${disp}`),
          restoreBtn);
      }))) : null;

    mount(host,
      h('div', { class: 'card-body stack-sm' },
        h('div', { class: 'ws-scope-summary' },
          h('span', { class: 'cell-sub' }, scopeSummary(d)),
          h('div', { class: 'ws-scope-pills' },
            !showCapsControl ? capsPill : null,
            geColumn ? badge(t('Gemini Enterprise: {n}', { n: fmt.int(geCount) }), 'success', { size: 'sm' }) : null,
            geColumn && counts.geUnknown ? badge(t('Subscription unknown: {n}', { n: fmt.int(counts.geUnknown) }), 'warning', { size: 'sm' }) : null)),
        capsControlRow,
        problem ? banner({ tone: 'warning', title: t('The project list could not be refreshed'), text: `${errorText(problem)} ${t('The last known list is shown.')}` }) : null,
        d.truncated && !truncatedNotice ? banner({ tone: 'warning', title: t('Not every project in the scope is listed'), text: t('Discovery stopped at {n} projects. Raise the maximum or narrow the scope.', { n: fmt.int(d.maxProjects) }) }) : null,
        warningsNotice(warnings)),
      dataTable({
        columns: [
          { key: 'id', label: t('Project ID'), render: (r) => h('span', { class: 'cell-mono fw-600' }, r.id) },
          {
            key: 'displayName', label: t('Display name'),
            render: (r) => {
              const disp = r.displayName || r.name;
              return disp ? h('span', null, disp) : h('span', { class: 'text-muted' }, DASH);
            },
            value: (r) => r.displayName || r.name || '',
            csv: (r) => r.displayName || r.name || '',
          },
          { key: 'source', label: t('Source'), render: (r) => scopeSourceBadge(r.source), value: (r) => (r.source in SOURCE_ORDER ? SOURCE_ORDER[r.source] : 9), csv: (r) => r.source || '' },
          hasCapsManaged ? {
            key: 'capsManaged', label: t('Caps API'),
            render: (r) => capsManagedBadge(r.capsManaged),
            value: (r) => (r.capsManaged === true ? 0 : (r.capsManaged === false ? 1 : 2)),
            csv: (r) => (typeof r.capsManaged === 'boolean' ? String(r.capsManaged) : ''),
          } : null,
          geColumn ? {
            key: 'ge', label: t('Gemini Enterprise'), render: (r) => geBadge(r.ge),
            value: (r) => (r.ge === true ? 0 : (r.ge === false ? 2 : 1)),
            csv: (r) => (r.ge === null || r.ge === undefined ? '' : String(r.ge)),
          } : null,
          {
            key: 'parent', label: t('Organization / Folder'),
            render: (r) => h('div', { class: 'row wrap' },
              h('span', { class: 'cell-mono muted' }, r.parent || DASH),
              r.sameOrg ? badge(t('Same organization'), 'neutral', { size: 'sm' }) : null),
          },
          {
            key: 'labels', label: t('Labels'), sortable: false, render: labelsCell,
            csv: (r) => (r.labels && typeof r.labels === 'object' ? Object.entries(r.labels).map(([k, v]) => `${k}=${v}`).join('|') : ''),
          },
          admin ? {
            key: 'actions', label: '', actions: true, align: 'right', sortable: false,
            render: (r) => {
              if (r.source === 'hub' || r.source === 'primary' || r.id === primary) return h('span');
              const exBtn = button({
                label: t('Exclude'),
                icon: 'eye-off',
                size: 'sm',
                variant: 'ghost',
                title: t('Exclude {id} from workspace scan', { id: r.id }),
              });
              exBtn.addEventListener('click', () => toggleExclude(exBtn, r.id, true));
              return exBtn;
            },
          } : null,
        ].filter(Boolean),
        rows,
        searchable: rows.length > 8,
        pageSize: 10,
        initialSort: { key: 'source', dir: 'asc' },
        exportName: 'workspace-projects',
        emptyText: t('No project is in the scope yet.'),
      }),
      excludedStrip,
      h('div', { class: 'form-actions' },
        h('span', { class: 'muted' }, t('Order: Hub → Pinned → In scope / Auto-discovered. Grant the service account read access on the folder, org, or each project.'))));
  };
  api.get('/api/v1/scope/projects', null, { signal: ctx.signal }).then((res) => {
    if (!ctx.signal.aborted) show(res.data || {}, (res.meta && res.meta.warnings) || []);
  }).catch((e) => {
    if (isAbort(e) || ctx.signal.aborted) return;
    const ws = (store.boot && store.boot.workspace) || {};
    const details = Array.isArray(ws.projectDetails) && ws.projectDetails.length
      ? ws.projectDetails
      : (ws.projects || []).map((p) => ({ id: p, name: p, displayName: p, parent: null, source: p === primary ? 'hub' : 'pinned' }));
    if (!details.length) {
      mount(host, h('div', { class: 'card-body' }, errorState(e, { compact: true, onRetry: () => ctx.rerender() })));
      return;
    }
    show({ projects: details, scopeType: getPath(data.effective, ['workspace', 'scope_type']) }, [], e);
  });
  return c;
}

function modules(ctx, panel, data, editable) {
  const eff = getPath(data.effective, ['modules']) || {};
  const over = getPath(data.overrides, ['modules']) || {};
  const values = {};
  const rows = MODULES.map(([id, label, desc]) => h('div', { class: 'setting-row' },
    h('div', { class: 'setting-info' },
      h('div', { class: 'setting-title' }, t(label), over[id] !== undefined ? h('span', { class: 'override-tag' }, t('Customized')) : null),
      h('div', { class: 'setting-desc' }, t(desc))),
    h('div', { class: 'setting-control' }, switchInput({ checked: eff[id] !== false, disabled: !editable, label: t(label), onChange: (v) => { values[id] = v; } }))));
  const save = button({ label: t('Save modules'), variant: 'primary' });
  save.addEventListener('click', async () => {
    if (!editable) {
      alertPermissionRequired({ action: t('Save modules') });
      return;
    }
    if (!Object.keys(values).length) { toast({ title: t('No changes to save'), tone: 'info', timeout: 2500 }); return; }
    setBusy(save, true, t('Saving'));
    try {
      await api.post('/api/v1/settings', { section: 'modules', values });
      toast({ title: t('Modules updated'), text: t('Disabled modules are hidden and their queries are skipped.'), tone: 'success' });
      await afterSave(ctx);
    } catch (e) {
      setBusy(save, false);
      toast({ title: t('Save failed'), text: errorText(e), tone: 'danger' });
    }
  });
  const c = card({ title: t('Modules'), subtitle: t('Turn product modules on or off for this workspace. Disabled modules are hidden for every user and their data sources are not queried.'), bordered: true, flush: true, body: h('div', null, rows) });
  c.append(h('div', { class: 'form-actions' }, save));
  panel.append(c);
}

function models(ctx, panel, data, editable) {
  panel.append(sectionForm(ctx, {
    title: t('Model catalog policy'), subtitle: t('How newly discovered models are handled.'), section: 'model_catalog', data, editable,
    extraActions: button({ label: t('Open catalog'), icon: 'layers', onClick: () => ctx.navigate('#/models') }),
    fields: [
      { path: ['auto_enable_new_models'], label: t('Automatically enable new models'), type: 'switch', help: t('New Gemini series and partner models start being tracked as soon as they appear.') },
      { path: ['ai_grouping'], label: t('AI-assisted SKU grouping'), type: 'switch', help: t('Use the AI engine to refine how billing SKUs are grouped into models (cached for 6 hours).') },
      { path: ['excluded_sku_patterns'], label: t('Excluded SKU patterns'), type: 'list', help: t('Case-insensitive substrings. Matching SKUs are excluded from every cost and token view.') },
      { path: ['disabled_models'], label: t('Disabled models'), type: 'list', mono: true, help: t('Model keys excluded from tracking. Easier to manage from the catalog.') },
    ],
  }));
}

async function ai(ctx, panel, data, editable) {
  const eff = getPath(data.effective, ['ai_engine']) || {};
  let discovered = null;
  try { discovered = (await api.get('/api/v1/ai/models', null, { signal: ctx.signal })).data; } catch (e) { discovered = null; }
  if (ctx.signal.aborted) return;
  const ids = [...new Set([...(eff.models || []), ...((discovered && discovered.models) || []).map((m) => m.id)])];
  panel.append(sectionForm(ctx, {
    title: t('AI engine'), subtitle: t('Gemini model used by AI Analyst, FinOps spike analysis and optional SKU grouping. Users can switch among allowed models.'), section: 'ai_engine', data, editable,
    fields: [
      { path: ['default_model'], label: t('Default model'), type: 'select', options: ids.map((id) => ({ value: id, label: id })) },
      { path: ['location'], label: t('Gemini Platform location'), mono: true, help: t('global is recommended for the latest Gemini models.') },
      { path: ['models'], label: t('Allowed models'), type: 'list', mono: true, help: t('Comma separated model IDs users may select.') },
      { path: ['discover_models'], label: t('Discover available models'), type: 'switch', help: t('List Gemini models available to the project through the Gemini Platform Models API.') },
      { path: ['restrict_to_allowed'], label: t('Restrict to allowed models'), type: 'switch', help: t('Reject requests for models that are not in the allowed list.') },
      { path: ['fallback_models'], label: t('Fallback models'), type: 'list', mono: true, itemCheck: (v) => MODEL_ID_RE.test(v), itemError: (v) => t('"{value}" is not a valid model ID.', { value: v }), tip: t('Comma separated model IDs tried in order when a requested model is not available in this project, for example a preview model.') },
    ],
  }));
  const testModel = h('span');
  let pick = eff.default_model || ids[0];
  mount(testModel, selectInput(ids.map((id) => ({ value: id, label: id })), pick, (v) => { pick = v; }, { 'aria-label': t('Model to test') }));
  const result = h('div');
  const testBtn = button({ label: t('Run test'), icon: 'play' });
  testBtn.addEventListener('click', async () => {
    if (!editable) {
      alertPermissionRequired({ action: t('Run test') });
      return;
    }
    setBusy(testBtn, true, t('Testing'));
    try {
      const r = (await api.post('/api/v1/ai/test', { model: pick })).data;
      mount(result, banner({ tone: r.ok ? 'success' : 'danger', title: r.ok ? t('{model} responded in {ms}', { model: r.model, ms: fmt.duration(r.latencyMs) }) : t('Model test failed'), text: serverText(r.message) }));
    } catch (e) {
      mount(result, banner({ tone: 'danger', title: t('Model test failed'), text: errorText(e) }));
    } finally {
      setBusy(testBtn, false);
    }
  });
  panel.append(card({
    title: t('Discovered models'),
    subtitle: discovered ? t('Discovery status: {s}', { s: discovered.discoveryStatus }) : t('Model discovery unavailable'),
    body: h('div', { class: 'stack' },
      h('div', { class: 'chips' }, ((discovered && discovered.models) || []).map((m) => chip(`${m.id}${m.source === 'discovered' ? '' : ' *'}`, { title: m.source }))),
      h('p', { class: 'muted' }, t('* configured in the allowed list')),
      h('div', { class: 'row wrap' }, testModel, testBtn),
      result),
  }));
}

function isCapsVersionAtLeast(version, major, minor, patch = 0) {
  const m = /(\d+)\.(\d+)(?:\.(\d+))?/.exec(String(version || ''));
  if (!m) return null;
  const a = [Number(m[1]), Number(m[2]), Number(m[3] || 0)];
  const b = [major, minor, patch];
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return true;
}

function excludeIncludedQuotaEditor(ctx) {
  return ({ value, set, editable }) => {
    const caps = (store.boot && store.boot.capsApi) || {};
    let current = Boolean(value);
    const known = caps.configured && caps.version ? isCapsVersionAtLeast(caps.version, 1, 5, 0) : null;
    let supported = known !== false;
    const labelText = t('Exempt included seat quota (Regular Quota = $0; bill Overage only)');
    const row = h('div', { class: 'quota-toggle-row' });
    const note = h('div', { class: 'quota-toggle-note' });
    const renderToggle = () => {
      const disabled = !editable || !supported;
      const sw = switchInput({
        checked: current,
        disabled,
        label: labelText,
        onChange: (v) => {
          if (!supported) return;
          current = Boolean(v);
          set(current);
          syncNote();
        },
      });
      row.title = !supported ? t('Runtime Regular Quota switching requires Caps API v1.5.0+.') : '';
      mount(row,
        sw,
        h('span', { class: supported ? 'fw-600' : 'text-muted' }, labelText),
        !supported ? badge(t('Caps API v1.5+ required'), 'neutral', { size: 'sm', title: t('Runtime Regular Quota switching requires Caps API v1.5.0+.') }) : null);
      syncNote();
    };
    const syncNote = () => {
      if (!supported) {
        note.textContent = t('Runtime Regular Quota switching requires Caps API v1.5.0+. Other policy settings save normally with zero errors.');
        return;
      }
      note.textContent = current
        ? t('On (Overage only): Regular Quota tokens are waived at $0; only Overage usage beyond included seat quota is billed and counted toward cost caps.')
        : t('Off (default \u2014 Bill all usage): both Regular Quota and Overage tokens are billed at list price and counted toward cost caps.');
    };
    renderToggle();
    if (caps.configured && known === null) {
      api.get('/api/v1/health', null, { signal: ctx.signal }).then((res) => {
        if (ctx.signal.aborted) return;
        const c = res && res.data && res.data.capsApi;
        if (c && store.boot) store.boot.capsApi = c;
        if (c && c.version && isCapsVersionAtLeast(c.version, 1, 5, 0) === false) {
          supported = false;
          renderToggle();
        }
      }).catch(() => { /* leave toggle interactive; backend safely strips unsupported field on legacy Caps API */ });
    }
    return { el: h('div', { class: 'stack-sm' }, row, note) };
  };
}

function governance(ctx, panel, data, editable) {
  const workspaceTz = getPath(data.effective, ['workspace', 'timezone']) || 'UTC';
  const ag = getPath(data.effective, ['governance', 'antigravity']) || {};
  const isLegacyCredit = ag.cap_model === 'credit_budget';
  const legacyCreditFields = isLegacyCredit ? [
    { path: ['cap_model'], label: t('Caps'), type: 'select', options: [{ value: 'period', label: t('Fixed caps per period') }, { value: 'credit_budget', label: t('Weekly free credit + monthly paid budget') }], help: t('Legacy credit-budget mode is active. Switch to Fixed caps per period for standard cap management.') },
    { path: ['credit_per_user_month'], label: t('Antigravity credit per user and month (USD)'), type: 'number', min: 0, step: 0.5, help: t('Gemini Enterprise Standard 10, Plus 15. Used by the credit-based cap and the monthly usage report.') },
    { path: ['paid_budget_month'], label: t('Paid budget per person per month (USD)'), type: 'number', min: -1, step: 'any', help: t('-1 = no limit, 0 = credits only.') },
    { path: ['org_paid_budget_month'], label: t('Paid budget for everyone per month (USD)'), type: 'number', min: -1, step: 'any', help: t('-1 = no limit.') },
  ] : [];
  const capFields = [
    { path: ['enforcement_mode'], label: t('Enforcement mode'), type: 'select', options: [{ value: 'manual', label: t('Manual review') }, { value: 'auto', label: t('Automatic suspension') }], tip: t('Automatic suspends users over their cap until the period resets; manual waits for an administrator decision.') },
    { path: ['cap_scope'], label: t('Multi-project scope'), type: 'select', options: [{ value: 'total', label: t('Total across all managed projects (recommended)') }, { value: 'per_project', label: t('Per project separately') }], tip: t('Total sums each person\'s usage across every Caps API managed project against one unified cap.') },
    { path: ['exclude_included_quota'], label: t('Regular quota billing'), type: 'custom', wide: true, render: excludeIncludedQuotaEditor(ctx) },
    ...legacyCreditFields,
    { path: ['token_cap'], label: t('Token cap per user'), type: 'number', min: 0, step: 1000, emptyZero: true, placeholder: t('0 = No limit (unlimited)'), help: t('0 = No limit (unlimited)') },
    { path: ['request_cap'], label: t('Request cap per user'), type: 'number', min: 0, step: 10, emptyZero: true, placeholder: t('0 = No limit (unlimited)'), help: t('0 = No limit (unlimited)') },
    { path: ['cost_cap'], label: t('Cost cap per person'), type: 'number', min: 0, step: 'any', emptyZero: true, placeholder: t('0 = No limit (unlimited)'), help: t('Amount in the currency below. 0 = No limit (unlimited).') },
    { path: ['currency'], label: t('Currency'), type: 'currency', emptyLabel: t('Billing account currency'), tip: t('Cost caps and estimates are shown in this currency') },
    { path: ['period'], label: t('Settlement period'), type: 'select', options: [['daily', 'Daily'], ['weekly', 'Weekly'], ['monthly', 'Monthly'], ['custom', 'Custom cycle'], ['wtu_cycle', 'With GE weekly quota reset'], ['all', 'Last 90 days']].map(([v, l]) => ({ value: v, label: t(l) })) },
    { path: ['window'], label: t('Window'), type: 'select', options: [{ value: 'calendar', label: t('Calendar (fixed reset)') }, { value: 'rolling', label: t('Rolling') }] },
    { path: ['reset_timezone'], label: t('Reset time zone'), type: 'timezone', keep: [workspaceTz], help: t('Empty uses the workspace time zone') },
    { path: ['reset_weekday'], label: t('Weekly reset day'), type: 'select', numeric: true, options: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'].map((d, i) => ({ value: String(i), label: t(d) })), tip: t('Used for weekly fixed caps (every 7 days).') },
    { path: ['reset_day'], label: t('Monthly start day'), type: 'number', min: 1, max: 31, integer: true, tip: t('Day of the month (1-31) when monthly cap periods begin. Shorter months use their last day.') },
    { path: ['cycle_days'], label: t('Cycle length (days)'), type: 'number', min: 1, max: 92, integer: true, tip: t('Used when the settlement period is Custom cycle (1-92 days).') },
    { path: ['cycle_start'], label: t('Custom cycle start date'), type: 'date', tip: t('Anchor date (YYYY-MM-DD) for custom cycles.') },
    { path: ['reset_time'], label: t('Reset time'), mono: true, placeholder: '00:00', help: t('HH:MM in the reset time zone'), check: (v) => (!v || /^([01]\d|2[0-3]):[0-5]\d$/.test(v) ? '' : t('Enter the reset time as HH:MM, for example 09:00.')) },
    { path: ['usage_source'], label: t('FinOps token readings'), type: 'select', options: [{ value: 'auto', label: t('Automatic') }, { value: 'bigquery', label: t('BigQuery log sink') }, { value: 'logging', label: t('Cloud Logging API') }] },
    { path: ['webhook_url'], label: t('Notification webhook'), mono: true, tip: t('HTTPS Slack or Google Chat webhook for budget threshold alerts.'), placeholder: 'https://chat.googleapis.com/...', check: (v) => (!v || isHttpsUrl(v) ? '' : t('Enter an https address or leave it empty.')) },
  ];
  panel.append(sectionForm(ctx, {
    title: t('AI usage cap policy'), subtitle: t('Synced to the Caps API policy on save; the Caps API evaluates and enforces the caps.'), section: 'governance', data, editable,
    intro: isLegacyCredit ? banner({
      tone: 'info',
      title: t('Legacy credit-budget cap model'),
      text: t('This workspace still uses the legacy weekly credit + monthly paid budget model. Legacy settings are shown below for upgrade compatibility.'),
    }) : h('p', { class: 'cell-sub' }, t('Default: no cap (unlimited). Limits apply only when set to a value greater than 0.')),
    // Multiple cards share the governance section: this one resets its own keys and the cap keys that no card shows,
    // never the credit or enforcement settings below.
    resetKeys: capFields.map((f) => f.path.join('.')).concat(['model_prices', 'credit_model_prefixes', 'legacy_marker_roles', 'inference_log', 'audit_log_name']),
    fields: capFields,
  }));
  if (isLegacyCredit) panel.append(creditForm(ctx, data, editable));
  panel.append(enforcementForm(ctx, data, editable));
  panel.append(sectionForm(ctx, {
    title: t('Agent lifecycle'), subtitle: t('Thresholds used to classify agents in the registry.'), section: 'agent_lifecycle', data, editable,
    fields: [
      { path: ['idle_days'], label: t('Idle after (days)'), type: 'number', min: 1 },
      { path: ['deprecation_days'], label: t('Deprecation candidate after (days)'), type: 'number', min: 1 },
    ],
  }));
  panel.append(sectionForm(ctx, {
    title: t('Cost spike detection'), section: 'finops', data, editable,
    fields: [
      { path: ['spike_threshold_pct'], label: t('Day-over-day threshold (%)'), type: 'number', min: 1 },
      { path: ['spike_min_delta'], label: t('Minimum increase (billing currency)'), type: 'number', min: 0, step: 0.5 },
    ],
  }));
  panel.append(sectionForm(ctx, {
    title: t('Agent Gateway scope'), section: 'gateway', data, editable,
    fields: [{ path: ['services'], label: t('Monitored services'), type: 'textarea', asList: true, mono: true, rows: 5, help: t('One API service name per line.') }],
  }));
  panel.append(sectionForm(ctx, {
    title: t('AI Analyst limits'), section: 'analyst', data, editable,
    fields: [
      { path: ['max_bytes_billed'], label: t('Maximum bytes billed per query'), type: 'number', min: 10000000, step: 1000000000 },
      { path: ['max_rows'], label: t('Maximum rows returned'), type: 'number', min: 10, max: 5000 },
      { path: ['allow_viewers'], label: t('Allow viewers to use AI Analyst'), type: 'switch',
        tip: t('Query results can include free text, such as prompts, that the dashboards hide from viewers. Off by default.') },
    ],
  }));
}

/* ------------------------------------------------------------------ enforcement, credit and chargeback settings */

const BACKENDS = ['iam_deny', 'notify_only'];
const ENFORCEMENT_KEYS = ['enforcement_backend', 'deny_antigravity', 'deny_ge_app', 'deny_agent_platform', 'block_batch_prediction', 'service_account_caps', 'spend_caps'];
const KNOWN_TIERS = ['SUBSCRIPTION_TIER_ENTERPRISE', 'SUBSCRIPTION_TIER_SEARCH_AND_ASSISTANT', 'SUBSCRIPTION_TIER_ENTERPRISE_EMERGING', 'SUBSCRIPTION_TIER_CONSUMPTION_ONLY'];
const TIER_RE = /^SUBSCRIPTION_TIER_[A-Z0-9_]{1,60}$/;
const OTHER_TIER = 'other';
const LABEL_KEY_RE = /^([a-z][a-z0-9_-]{0,62})?$/;
const DATASET_REF_RE = /^(?:[a-z][a-z0-9-]{4,61}[a-z0-9][.:])?[A-Za-z0-9_]{1,1024}$/;

function backendOptions() {
  return [
    {
      value: 'iam_deny', label: t('IAM deny policy'),
      desc: t('The Caps API lists suspended people in its IAM deny policy. Works for many projects and also stops access granted through groups, folders, the organization or a workforce identity provider.'),
    },
    {
      value: 'notify_only', label: t('Notify only'),
      desc: t('Plans suspensions and sends notifications, but never changes access. Use it to try a policy first.'),
    },
  ];
}

function denyWarning() {
  return banner({
    tone: 'warning',
    title: t('Before you use the deny policy'),
    text: h('ul', { class: 'stack-sm' },
      h('li', null, t('The Caps API enforcer job holds Deny Admin (roles/iam.denyAdmin) on the organization; the Caps API installer grants it. This control plane holds no IAM deny role.')),
      h('li', null, t('Google Cloud limits deny policies to 2,500 people and ~300 KiB per resource; beyond that, the Caps API automatically shards policies and overflows extra people to folders or the organization with a project-scoped tag condition.')),
      h('li', null, t('Changes take a few minutes to reach every Google Cloud service.'))),
  });
}

/** Enforcement method as radio cards with a plain explanation of each, plus the deny policy requirements. */
function backendChooser({ value, set, editable }) {
  const group = `backend-${Math.random().toString(36).slice(2, 8)}`;
  let current = BACKENDS.includes(value) ? value : 'iam_deny';
  const denyBox = h('div', { hidden: current !== 'iam_deny' ? true : null }, denyWarning());
  const notifyBox = h('div', { hidden: current !== 'notify_only' ? true : null },
    banner({ tone: 'info', text: t('Nobody is suspended with Notify only: enforcement runs plan, notify and record what they would do.') }));
  const options = backendOptions().map((o) => {
    const input = h('input', { type: 'radio', name: group, value: o.value, checked: o.value === current, disabled: !editable || null });
    input.addEventListener('change', () => {
      if (!input.checked) return;
      current = o.value;
      denyBox.hidden = current !== 'iam_deny';
      notifyBox.hidden = current !== 'notify_only';
      set(current);
    });
    return h('label', { class: 'wb-pick' }, input, h('span', { class: 'wb-pick-text' },
      h('span', { class: 'wb-pick-name' }, o.label),
      h('span', { class: 'wb-pick-what' }, o.desc)));
  });
  return { el: h('div', { class: 'stack-sm' }, h('div', { class: 'wb-pick-list', role: 'radiogroup', 'aria-label': t('Enforcement method') }, options), denyBox, notifyBox) };
}

export function geAppToggle({ value, set, editable }) {
  const warn = h('div', { hidden: value ? null : true }, banner({
    tone: 'warning',
    text: t('Suspended people also lose the Gemini Enterprise assistant (the web app), not only Antigravity. Turn this on only after checking it with a test user in one project.'),
  }));
  const sw = switchInput({ checked: Boolean(value), disabled: !editable, label: t('Also deny the Gemini Enterprise app'), onChange: (v) => { warn.hidden = !v; set(v); } });
  const uncounted = ((store.boot && store.boot.capsApi) || {}).usageSource === 'logging' ? banner({
    tone: 'info', text: t('The Caps API runs without BigQuery, so it has no Gemini Enterprise counts: a cap on Gemini Enterprise cannot be measured.'),
  }) : null;
  return { el: h('div', { class: 'stack-sm' }, h('div', { class: 'row' }, sw), warn, uncounted) };
}

function agentPlatformToggle({ value, set, editable }) {
  const warn = h('div', { hidden: value ? null : true }, banner({
    tone: 'warning',
    text: t('Suspended people also lose every Gemini Platform model call at the attachment points (for example their own scripts and apps), not only Antigravity. Service accounts are only blocked when a cap of theirs says so. You see who is affected before it is saved.'),
  }));
  const sw = switchInput({ checked: Boolean(value), disabled: !editable, label: t('Also deny Gemini Platform model calls'), onChange: (v) => { warn.hidden = !v; set(v); } });
  return { el: h('div', { class: 'stack-sm' }, h('div', { class: 'row' }, sw), warn) };
}

function batchToggle({ value, set, editable }) {
  const state = ((store.boot && store.boot.capsApi) || {}).batchPredictionBlock;
  const on = value === 'on';
  const warn = h('div', { hidden: on ? true : null }, banner({
    tone: 'warning',
    text: t('While this is off, a suspended person or service account can still start batch prediction jobs. Google Cloud checks another permission for them than for online calls.'),
  }));
  const sw = switchInput({ checked: on, disabled: !editable, label: t('Also deny batch prediction jobs'), onChange: (v) => { warn.hidden = v; set(v ? 'on' : 'off'); } });
  const leaving = !on && state && state.setting === false && state.complete === false
    ? h('p', { class: 'cell-sub' }, t('The permission is still being removed from the deny policies. Do not go back to an older Caps API yet.')) : null;
  return { el: h('div', { class: 'stack-sm' }, h('div', { class: 'row' }, sw), warn, leaving) };
}

const PROTECTION_TEXT = {
  forbidden: 'The Caps API key of this dashboard lacks the scopes caps:write and users:write.',
  identity_unknown: 'The service account this dashboard runs as is not known. Set RUNTIME_SERVICE_ACCOUNT when it does not run on Cloud Run.',
  unavailable: 'The Caps API did not answer.',
  error: 'The Caps API did not accept the entry.',
};

/** Whether the Caps API protects the service account of this dashboard from being blocked. Never shown as success
 * unless the Caps API listed it. */
function protectionBanner(p) {
  if (!p || p.status === 'unsupported' || p.status === 'not_configured') return null;
  if (p.status === 'confirmed') {
    return h('span', { class: 'form-status-text' }, icon('shield-check', { size: 14 }), h('span', null, t('This dashboard is protected from being blocked')), h('span', { class: 'cell-mono muted' }, p.email || ''));
  }
  return banner({
    tone: 'warning', title: t('This dashboard is not protected from being blocked'),
    text: `${t(PROTECTION_TEXT[p.status] || PROTECTION_TEXT.error)} ${t('Gemini Platform blocking cannot be turned on until this is solved.')}`,
  });
}

function enforcementForm(ctx, data, editable) {
  const ag = getPath(data.effective, ['governance', 'antigravity']) || {};
  const caps = (store.boot && store.boot.capsApi) || {};
  let capsText = t('Not configured: set CAPS_API_BASE_URL and the API key secret (CAPS_API_KEY)');
  if (caps.configured) {
    capsText = caps.reachable === false ? t('Configured, not reachable (check Data source health in the top bar)')
      : (caps.version ? t('Connected, version {v}', { v: caps.version }) : t('Configured'));
  }
  const have = Array.isArray(caps.capabilities) ? caps.capabilities : [];
  const modern = have.includes('policy_preview') && have.includes('service_account_caps');
  const old = caps.configured && caps.reachable && !modern;
  const intro = h('div', { class: 'form-status' },
    old ? banner({ tone: 'info', title: t('Upgrade the Caps API to 1.9.0'), text: t('Until then Gemini Platform blocking cannot be turned on here, because this dashboard cannot make sure that it does not block itself. What is already on stays on.') }) : null,
    protectionBanner(caps.selfProtection),
    caps.enforcer && caps.enforcer.ready === false ? banner({ tone: 'warning', title: t('The Caps API enforcer job is not up to date'), text: t('It has not run since the upgrade, so new protections and alert-only caps are stored but not applied yet. Run the enforcer job once.') }) : null,
    h('span', { class: 'form-status-text' }, icon('server', { size: 14 }), h('span', null, t('Caps API')),
      h('span', { class: caps.configured ? null : 'muted' }, capsText),
      infoTip(t('The Caps API applies every suspension and block (its enforcer job, scheduler and real-time usage events). Surge guard and change budget are set in the Caps API.'), { size: 12 })));
  return sectionForm(ctx, {
    title: t('Enforcement'),
    subtitle: t('How a suspension is applied and to which services. Saving shows who would be affected first.'),
    section: 'governance', data, editable, showDefaults: true, intro, resetKeys: ENFORCEMENT_KEYS,
    confirm: async (values) => {
      if (values.enforcement_backend === undefined) return true;
      const opt = backendOptions().find((o) => o.value === values.enforcement_backend);
      return confirmDialog({
        title: t('Change the enforcement method'),
        message: t('From the next enforcement run, suspensions are applied with {method}. Check the requirements shown with the option before you continue.', { method: opt ? opt.label : values.enforcement_backend }),
        confirmLabel: t('Apply'),
        tone: values.enforcement_backend === 'iam_deny' ? 'danger' : 'primary',
      });
    },
    fields: [
      { path: ['enforcement_backend'], label: t('Enforcement method'), type: 'custom', wide: true, options: backendOptions(), render: backendChooser },
      modern ? { path: ['deny_antigravity'], label: t('Cap Antigravity'), type: 'switch', tip: t('Antigravity usage counts toward the caps and Antigravity is denied when a cap is reached. At least one service stays selected.') } : null,
      { path: ['deny_ge_app'], label: t('Also deny the Gemini Enterprise app'), type: 'custom', render: geAppToggle, tip: t('Used with the IAM deny policy. Off: only Antigravity is denied.') },
      { path: ['deny_agent_platform'], label: t('Also deny Gemini Platform model calls'), type: 'custom', render: agentPlatformToggle, tip: t('Used with the IAM deny policy. Antigravity signed in with Application Default Credentials or pay-as-you-go calls Gemini Platform models directly, which the Antigravity permission does not stop. On: suspended people are denied aiplatform.googleapis.com/endpoints.predict as well.') },
      modern && have.includes('block_batch_prediction') ? { path: ['block_batch_prediction'], label: t('Also deny batch prediction jobs'), type: 'custom', render: batchToggle, tip: t('Applies where Gemini Platform is denied. Before you go back to a Caps API older than 1.9.0, turn this off and wait for one enforcement run: the older version cannot read a deny policy that contains this permission.') } : null,
      modern ? {
        path: ['service_account_caps'], label: t('Default caps and service accounts'), type: 'select',
        options: [
          { value: 'explicit_only', label: t('Alert only (recommended)') },
          { value: 'inherit', label: t('Block them like people') },
        ],
        tip: t('Applies to service accounts without a cap of their own. Blocking one can stop an application.'),
      } : null,
      { heading: t('Project hard caps') },
      { path: ['spend_caps'], label: t('Manage project hard caps'), type: 'switch', tip: t('Lets project budgets set to Hard cap (Chargeback > Monthly budgets) create a Caps API project hard cap. The Caps API then stops the AI usage of that project when its budget is spent (list prices; not instant). Off: project budgets only notify.') },
    ].filter(Boolean),
  });
}

function tierName(tier) {
  switch (tier) {
    case 'SUBSCRIPTION_TIER_ENTERPRISE': return t('Standard edition');
    case 'SUBSCRIPTION_TIER_SEARCH_AND_ASSISTANT': return t('Plus edition');
    case 'SUBSCRIPTION_TIER_ENTERPRISE_EMERGING': return t('Standard edition (emerging markets)');
    case 'SUBSCRIPTION_TIER_CONSUMPTION_ONLY': return t('Pay-as-you-go');
    default: return tier;
  }
}

/**
 * Rows of 'SUBSCRIPTION_TIER_X=amount' (credit_by_tier, seat_prices): a license edition and an amount in USD per
 * month. Custom field of sectionForm; entries are sent exactly as typed and validated by the server as well.
 */
function tierAmountEditor({ value, set, editable, unit }) {
  const rows = [];
  let invalidTarget = null;
  const list = h('div', { class: 'price-rows' });
  // The header row sits in a plain div: the grid display of .price-row would override the hidden attribute.
  const head = h('div', null, h('div', { class: ['price-row', 'price-head'], 'aria-hidden': 'true' },
    h('span', null, t('License edition')), h('span', null, t('Edition ID')), h('span', null, unit), h('span'), h('span')));
  const empty = h('div', { class: 'price-empty' }, t('No editions listed.'));
  const tierOf = (r) => (r.choice === OTHER_TIER ? r.idIn.value.trim().toUpperCase() : r.choice);
  const collect = () => rows.map((r) => `${tierOf(r)}=${r.amountIn.value.trim()}`);
  const emit = () => set(collect());
  const sync = () => {
    empty.hidden = rows.length > 0;
    head.hidden = rows.length === 0;
  };
  const addRow = (item = {}) => {
    const free = KNOWN_TIERS.find((k) => !rows.some((x) => tierOf(x) === k));
    const r = { choice: item.tier ? (KNOWN_TIERS.includes(item.tier) ? item.tier : OTHER_TIER) : (free || OTHER_TIER) };
    r.idIn = textInput({
      value: item.tier || (r.choice !== OTHER_TIER ? r.choice : ''), mono: true,
      attrs: { 'aria-label': t('Edition ID'), placeholder: 'SUBSCRIPTION_TIER_...', maxlength: 80, spellcheck: 'false', autocomplete: 'off', disabled: !editable || r.choice !== OTHER_TIER || null },
    });
    const options = KNOWN_TIERS.map((k) => ({ value: k, label: tierName(k) })).concat([{ value: OTHER_TIER, label: t('Other edition') }]);
    r.sel = selectInput(options, r.choice, (v) => {
      r.choice = v;
      r.idIn.disabled = !editable || v !== OTHER_TIER;
      r.idIn.value = v === OTHER_TIER ? '' : v;
      r.el.classList.remove('invalid');
      if (v === OTHER_TIER) r.idIn.focus();
      emit();
    }, { disabled: !editable || null, 'aria-label': t('License edition') });
    r.amountIn = textInput({ value: isNum(item.amount) ? String(item.amount) : '', type: 'number', attrs: { min: 0, max: 1000000, step: 'any', inputmode: 'decimal', 'aria-label': unit, disabled: !editable || null } });
    const remove = editable ? button({ icon: 'trash', variant: 'ghost', size: 'sm', title: t('Remove') }) : h('span');
    r.el = h('div', { class: 'price-row' }, r.sel, r.idIn, r.amountIn, h('span', { class: 'muted' }, unit), remove);
    if (editable) {
      remove.addEventListener('click', () => {
        rows.splice(rows.indexOf(r), 1);
        r.el.remove();
        sync();
        emit();
      });
    }
    [r.idIn, r.amountIn].forEach((x) => x.addEventListener('input', () => { r.el.classList.remove('invalid'); emit(); }));
    rows.push(r);
    list.append(r.el);
    sync();
    return r;
  };
  (Array.isArray(value) ? value : []).forEach((entry) => {
    const [left, right] = String(entry).split('=');
    const amount = right === undefined || String(right).trim() === '' ? NaN : Number(right);
    addRow({ tier: String(left || '').trim().toUpperCase(), amount: Number.isFinite(amount) ? amount : null });
  });
  sync();
  const validate = () => {
    invalidTarget = null;
    rows.forEach((r) => r.el.classList.remove('invalid'));
    const seen = new Set();
    for (let i = 0; i < rows.length; i += 1) {
      const r = rows[i];
      const n = i + 1;
      const tier = tierOf(r);
      const raw = r.amountIn.value.trim();
      const amount = Number(raw);
      const fail = (msg, target) => {
        r.el.classList.add('invalid');
        invalidTarget = target;
        return msg;
      };
      if (!TIER_RE.test(tier)) return fail(t('Row {n}: enter an edition ID such as SUBSCRIPTION_TIER_ENTERPRISE.', { n }), r.idIn);
      if (seen.has(tier)) return fail(t('Row {n}: {tier} is listed more than once.', { n, tier: tierName(tier) }), r.sel.querySelector('select'));
      seen.add(tier);
      if (raw === '' || !Number.isFinite(amount) || amount < 0 || amount > 1e6) return fail(t('Row {n}: enter an amount from 0 to 1,000,000.', { n }), r.amountIn);
    }
    return rows.length > 30 ? t('Enter at most {n} items.', { n: 30 }) : '';
  };
  const addBtn = editable ? button({ label: t('Add edition'), icon: 'plus', size: 'sm', onClick: () => { addRow(); emit(); } }) : null;
  return {
    el: h('div', { class: 'price-editor' }, head, list, empty, addBtn ? h('div', null, addBtn) : null),
    validate,
    focusInvalid: () => { if (invalidTarget) invalidTarget.focus(); },
  };
}

function creditForm(ctx, data, editable) {
  return sectionForm(ctx, {
    title: t('Antigravity credit per person'),
    subtitle: t('The free monthly credit each person can use before usage counts as paid, by license edition.'),
    section: 'governance', data, editable, showDefaults: true, resetKeys: ['credit_source', 'credit_by_tier'],
    fields: [
      {
        path: ['credit_source'], label: t('Credit source'), type: 'select',
        options: [
          { value: 'license', label: t('License edition of each person (recommended)') },
          { value: 'fixed', label: t('The same credit for everyone') },
        ],
        tip: t('License edition: the credit follows the edition of the Gemini Enterprise license assigned to each person, with the amounts below. People without a known license, and everyone with the same credit, get the credit per user and month of the cap policy. Individual rules always win.'),
      },
      {
        path: ['credit_by_tier'], label: t('Credit by license edition'), type: 'custom', wide: true,
        render: (o) => tierAmountEditor({ ...o, unit: t('USD per month') }),
        help: t('Standard 10 and Plus 15 by default. Editions not listed get the credit per user and month.'),
      },
    ],
  });
}

function chargebackSettings(ctx, panel, data, editable) {
  const on = isModuleEnabled('chargeback');
  if (!on) {
    panel.append(banner({ tone: 'info', title: t('The Chargeback module is off'), text: t('These settings apply once the module is turned on in Modules.') }));
  }
  panel.append(sectionForm(ctx, {
    title: t('Chargeback'),
    subtitle: t('How usage cost is divided between people, projects and organization units.'),
    section: 'chargeback', data, editable, showDefaults: true,
    extraActions: on ? button({ label: t('Open Chargeback'), icon: 'pie', variant: 'ghost', onClick: () => ctx.navigate('#/chargeback') }) : null,
    // The charged amount follows Regular quota billing (Governance policy): regular quota included, or billable
    // overage only. There is no separate credit allocation.
    intro: h('p', { class: 'muted' }, t('Amounts follow Regular quota billing in Governance policy: regular quota included, or billable overage only.')),
    fields: [
      {
        path: ['project_unit_label'], label: t('Project label for the unit'), mono: true, placeholder: 'cost-center', maxlength: 63,
        check: (v) => (LABEL_KEY_RE.test(v) ? '' : t('Use a lowercase label key: letters, digits, "_" or "-", starting with a letter.')),
        tip: t('Label whose value on a project names an organization unit (its cost center or unit ID). Usage in that project is charged to that unit. Empty = not used.'),
      },
      {
        path: ['seat_prices'], label: t('Seat price by license edition'), type: 'custom', wide: true,
        render: (o) => tierAmountEditor({ ...o, unit: t('USD per seat and month') }),
        tip: t('Monthly price of each assigned license seat, in USD. Empty = seats are not charged back.'),
      },
      {
        path: ['close_dataset'], label: t('Month close copy (BigQuery dataset)'), mono: true, placeholder: 'project.dataset',
        check: (v) => (!v || DATASET_REF_RE.test(v) ? '' : t('Enter dataset or project.dataset, or leave it empty.')),
        tip: t('Optional BigQuery dataset (dataset or project.dataset) that receives a copy of every month close.'),
      },
    ],
  }));
}

/* ------------------------------------------------------------------ data collection and cost */

/** Last and next automatic price check and the synced exchange rates, from the bootstrap pricing summary. */
function pricingStatus() {
  const pa = (store.boot && store.boot.pricingAlerts) || {};
  const sched = pa.schedule || {};
  const rates = Object.entries((pa.fx && pa.fx.rates) || {}).filter(([, r]) => r && isNum(r.rate));
  const parts = [pa.syncedAt ? t('Last checked {when}', { when: fmt.dateTime(pa.syncedAt) }) : t('Not checked yet')];
  if (sched.time) parts.push(t('Checked daily at {time} ({timezone})', { time: sched.time, timezone: sched.timezone || DASH }));
  if (sched.nextRunAt) parts.push(t('Next check {when}', { when: fmt.relative(sched.nextRunAt) }));
  return h('div', { class: 'form-status' },
    h('span', { class: 'form-status-text' }, icon('clock', { size: 14 }), h('span', null, parts.join(' \u00b7 '))),
    rates.length ? h('div', { class: 'chips' }, rates.map(([cur, r]) => chip(t('1 USD = {rate} {currency}', { rate: fxRateText(r.rate), currency: cur }), { title: fxSourceLabel(r.source) }))) : null);
}

function dataCollection(ctx, panel, data, editable) {
  const eff = data.effective || {};
  const wsTz = getPath(eff, ['workspace', 'timezone']) || 'UTC';
  const capCurrency = getPath(eff, ['governance', 'antigravity', 'currency']) || '';
  const aiDefault = getPath(eff, ['ai_engine', 'default_model']) || '';
  const aiModels = getPath(eff, ['ai_engine', 'models']) || [];
  const finopsOn = isModuleEnabled('finops');
  const telemetryOn = isModuleEnabled('telemetry');
  // Links from Cost & FinOps: ?price=<model> opens a price row, ?alias=<model> starts an alias line.
  const query = ctx.query || new URLSearchParams();
  const linked = (key) => {
    const v = String(query.get(key) || '').trim().toLowerCase();
    return editable && MODEL_KEY_RE.test(v) ? v : null;
  };
  const priceModel = linked('price');
  const aliasModel = linked('alias');
  if (query.has('price') || query.has('alias')) window.history.replaceState(null, '', '#/settings/data-collection');

  const pricingActions = [];
  if (finopsOn && editable) {
    const syncBtn = button({ label: t('Check prices now'), icon: 'refresh', title: t('Reads official prices and exchange rates with the saved settings.') });
    syncBtn.addEventListener('click', async () => {
      setBusy(syncBtn, true, t('Checking'));
      try {
        const p = (await api.post('/api/v1/finops/pricing/sync', {})).data || {};
        toast({ title: t('Prices and exchange rates synced'), text: pricingSyncText(p, p.displayCurrency), tone: (p.newAlertsCount || 0) > 0 ? 'warning' : 'success', timeout: 4000 });
        await afterSave(ctx);
      } catch (e) {
        setBusy(syncBtn, false);
        toast({ title: t('Sync failed'), text: errorText(e), tone: 'danger' });
      }
    });
    pricingActions.push(syncBtn);
  }
  if (finopsOn) pricingActions.push(button({ label: t('Cost & FinOps'), icon: 'card', variant: 'ghost', onClick: () => ctx.navigate('#/finops') }));
  const httpsError = (v) => t('"{value}" is not an https address.', { value: v });
  panel.append(sectionForm(ctx, {
    title: t('Prices and exchange rates'),
    subtitle: t('Official token prices and exchange rates for cost estimates when the billing export cannot be read. Nothing is built in: prices come from the sources below.'),
    section: 'pricing', data, editable, showDefaults: true,
    intro: pricingStatus(),
    extraActions: pricingActions.length ? h('div', { class: 'row wrap' }, pricingActions) : null,
    fields: [
      { heading: t('Currency and schedule') },
      { path: ['currency'], label: t('Display currency'), type: 'currency', emptyLabel: t('Automatic ({currency})', { currency: capCurrency || 'USD' }), tip: t('Currency of cost estimates and price tables, converted from USD with the synced exchange rate. Automatic uses the Antigravity cost cap currency, otherwise USD.') },
      { path: ['sync_time'], label: t('Daily check time'), type: 'time', tip: t('Local time of the automatic price and exchange rate check.') },
      { path: ['sync_timezone'], label: t('Check timezone'), type: 'timezone', emptyLabel: t('Workspace timezone ({tz})', { tz: wsTz }), help: t('Empty = workspace timezone.') },
      { heading: t('Official sources') },
      { path: ['catalog_services'], label: t('Cloud Billing Catalog services'), type: 'lines', rows: 3, tip: t('Display names of the services whose list prices are read, one per line.') },
      { path: ['include_partner_models'], label: t('Include partner models'), type: 'switch', tip: t('Also read list prices of partner models that are billed under their own Cloud Billing service.') },
      { path: ['storage_service'], label: t('Storage price service'), tip: t('Cloud Billing Catalog service whose streaming ingestion and storage prices are used for telemetry routing estimates.'), check: (v) => (v.length <= 80 ? '' : t('Enter at most {n} characters.', { n: 80 })) },
      { path: ['public_sources'], label: t('Google pricing pages'), type: 'lines', mono: true, rows: 3, wide: true, maxItems: 10, itemCheck: isGoogleDocUrl, itemError: (v) => t('"{value}" is not an https address on *.google.com or *.google.dev.', { value: v }), tip: t('One https address per line on *.google.com or *.google.dev. Read for models that the Cloud Billing Catalog does not list yet.') },
      { path: ['fx_sources'], label: t('Exchange rate feeds'), type: 'lines', mono: true, rows: 2, wide: true, maxItems: 5, itemCheck: isHttpsUrl, itemError: httpsError, tip: t('One https address per line that returns JSON rates based on USD. Used when the Cloud Billing Catalog has no rate for a currency.') },
      { heading: t('Model prices') },
      { path: ['model_aliases'], label: t('Model aliases'), type: 'lines', mono: true, rows: 3, wide: true, maxItems: 100, placeholder: 'my-tuned-model=gemini-2.5-flash', appendLine: aliasModel ? `${aliasModel}=` : null, itemCheck: isAlias, itemError: (v) => t('"{value}" must look like model=priced-model with lowercase model IDs.', { value: v }), tip: t('One per line as model=priced-model. A model without an official price, such as a tuned model, uses the price of the target model listed in Cost & FinOps.') },
      { path: ['model_overrides'], label: t('Administrator prices'), type: 'prices', wide: true, focusModel: priceModel, tip: t('USD per 1M tokens. An administrator price replaces the official price of that model. Leave Cached input empty to use the input price for cached tokens.') },
      { heading: t('Change alerts') },
      { path: ['alert_price_change_pct'], label: t('Price change alert (%)'), type: 'number', min: 0, max: 1000, step: 0.1, range: true, tip: t('Record an alert when a model price changes by at least this percentage between two checks. 0 = every change.') },
      { path: ['alert_fx_change_pct'], label: t('Exchange rate alert (%)'), type: 'number', min: 0, max: 1000, step: 0.1, range: true, tip: t('Record an alert when an exchange rate moves by at least this percentage between two checks. 0 = every change.') },
    ],
  }));

  panel.append(sectionForm(ctx, {
    title: t('Telemetry discovery'),
    subtitle: t('Sources are found from what your projects actually write to Cloud Logging and BigQuery. These limits only bound the work of each discovery run.'),
    section: 'telemetry', resetKeys: ['discovery'], data, editable, showDefaults: true,
    fields: [
      { path: ['discovery', 'max_projects'], label: t('Projects scanned'), type: 'number', min: 1, max: 50, integer: true, range: true, help: t('Projects read per discovery run, the workspace project first.') },
      { path: ['discovery', 'max_datasets_per_project'], label: t('Datasets per project'), type: 'number', min: 0, max: 200, integer: true, range: true, help: t('BigQuery datasets scanned for telemetry tables in each project. 0 = skip BigQuery tables.') },
      { path: ['discovery', 'max_tables_per_dataset'], label: t('Tables per dataset'), type: 'number', min: 1, max: 1000, integer: true, range: true, help: t('Tables read from each dataset. The rest are skipped with a notice.') },
      { path: ['discovery', 'activity_days'], label: t('Activity window (days)'), type: 'number', min: 1, max: 30, integer: true, range: true, help: t('Days of log volume used to rank sources and draw their activity.') },
      { path: ['discovery', 'sample_entries'], label: t('Sampled log entries'), type: 'number', min: 0, max: 1000, step: 10, integer: true, range: true, help: t('Recent entries read in one call to learn the payload fields. 0 = no sampling.') },
      { path: ['discovery', 'targeted_samples'], label: t('Extra samples for busy logs'), type: 'number', min: 0, max: 50, integer: true, range: true, help: t('Additional reads for busy logs that the shared sample missed.') },
      { path: ['discovery', 'max_log_entries'], label: t('Entries per dashboard view'), type: 'number', min: 100, max: 50000, step: 100, integer: true, range: true, help: t('Log entries a Cloud Logging dashboard reads per view. Every 1,000 entries is one API call.') },
      { path: ['discovery', 'dataset_hints'], label: t('Dataset name hints'), type: 'list', mono: true, maxItems: 30, itemCheck: isHint, itemError: (v) => t('"{value}" must be a lowercase word of letters, digits, "_", "-" or ".".', { value: v }), help: t('Comma separated. Datasets whose names contain these words are scanned first; nothing is excluded.') },
      { path: ['discovery', 'hidden_logs'], label: t('Hidden logs'), type: 'lines', mono: true, rows: 3, wide: true, maxItems: 100, help: t('Logs whose name contains any of these texts are never listed, one per line.') },
    ],
  }));

  let reanalyze = null;
  if (telemetryOn && editable) {
    reanalyze = button({ label: t('Analyze sources again'), icon: 'spark' });
    reanalyze.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('Analyze sources again'), message: t('Saved Gemini analyses are cleared, so the next discovery analyzes every source again with the current settings. This uses Gemini requests.'), confirmLabel: t('Clear analyses') });
      if (!ok) return;
      setBusy(reanalyze, true, t('Clearing'));
      try {
        const r = (await api.post('/api/v1/telemetry/profiles/refresh', {})).data || {};
        toast({ title: t('Saved analyses cleared'), text: t('{n} sources are analyzed again at the next discovery.', { n: fmt.int(r.removed || 0) }), tone: 'success' });
      } catch (e) {
        toast({ title: t('The change was not applied'), text: errorText(e), tone: 'danger' });
      } finally {
        setBusy(reanalyze, false);
      }
    });
  }
  panel.append(sectionForm(ctx, {
    title: t('Gemini analysis of telemetry'),
    subtitle: t('Gemini describes each discovered source, maps its dashboard fields and groups related logs. Results are kept per source and reused until they expire or the fields change.'),
    section: 'telemetry', resetKeys: ['ai'], data, editable, showDefaults: true, extraActions: reanalyze,
    fields: [
      { path: ['ai', 'enabled'], label: t('Analyze sources with Gemini'), type: 'switch', help: t('When off, sources are described and mapped by rules only.') },
      { path: ['ai', 'model'], label: t('Gemini model'), mono: true, suggestions: aiModels, placeholder: aiDefault, emptyLabel: t('AI engine default ({model})', { model: aiDefault || DASH }), check: (v) => (!v || MODEL_ID_RE.test(v) ? '' : t('Enter a model ID of lowercase letters, digits, "." or "-", or leave it empty.')), help: t('Empty = the AI engine default model. An unavailable model falls back automatically.') },
      { path: ['ai', 'batch_size'], label: t('Sources per request'), type: 'number', min: 5, max: 60, integer: true, range: true, help: t('Sources sent to Gemini in one request.') },
      { path: ['ai', 'max_sources'], label: t('Sources analyzed per run'), type: 'number', min: 0, max: 500, integer: true, range: true, help: t('The busiest sources first. 0 = no Gemini analysis.') },
      { path: ['ai', 'profile_ttl_hours'], label: t('Reuse an analysis for (hours)'), type: 'number', min: 1, max: 2160, integer: true, range: true, help: t('A source is analyzed again after this time, or earlier when its fields change.') },
      { path: ['ai', 'share_value_examples'], label: t('Share masked value examples'), type: 'switch', tip: t('Send up to four masked examples of fields with few distinct values for better labels. Fields that match the sensitive hints are never sampled.') },
    ],
  }));

  const hintError = (v) => t('"{value}" must be a lowercase word of letters, digits, "_", "-" or ".".', { value: v });
  const hint = (key, label, help) => ({ path: ['inference', key], label, type: 'words', mono: true, rows: 2, maxItems: 50, itemCheck: isHint, itemError: hintError, help });
  panel.append(sectionForm(ctx, {
    title: t('Field detection hints'),
    subtitle: t('Words in field names that help find the dashboard fields of a source, together with value statistics. Separate words with commas; an empty list uses the default hints.'),
    section: 'telemetry', resetKeys: ['inference', 'display_renames'], data, editable, cls: 'settings-form-2col',
    fields: [
      hint('time_hints', t('Time fields'), t('Names of the event time field.')),
      hint('user_hints', t('User fields'), t('Names of the user field, together with the share of e-mail-like values.')),
      hint('model_hints', t('Model fields'), t('Names of the model field.')),
      hint('token_hints', t('Token fields'), t('Names of numeric token count fields.')),
      hint('operation_hints', t('Operation fields'), t('Names of the operation or event type field.')),
      hint('status_hints', t('Status fields'), t('Names of the status or result field.')),
      hint('sensitive_hints', t('Sensitive fields'), t('Names of free-text fields such as prompts. Sources with them are marked sensitive, and their values are never summarized or sent as examples.')),
      { path: ['display_renames'], label: t('Product name replacements'), type: 'lines', rows: 2, maxItems: 30, itemCheck: isPair, itemError: (v) => t('"{value}" must look like From=To.', { value: v }), help: t('One per line as From=To. Applied to product names read from Google Cloud.') },
    ],
  }));

  const routingAction = telemetryOn ? button({ label: t('Telemetry Extensions'), icon: 'plug', variant: 'ghost', onClick: () => ctx.navigate('#/extensions') }) : null;
  panel.append(sectionForm(ctx, {
    title: t('BigQuery routing cost controls'),
    subtitle: t('Defaults for routes that copy log entries to BigQuery with the Log Router. Routed entries are billed as BigQuery streaming inserts and storage; each route can override these values.'),
    section: 'telemetry', resetKeys: ['routing'], data, editable, showDefaults: true, extraActions: routingAction,
    fields: [
      { heading: t('Destination') },
      { path: ['routing', 'dataset'], label: t('Routed dataset'), mono: true, check: (v) => (/^[A-Za-z0-9_]{1,1024}$/.test(v) ? '' : t('Use letters, digits and underscores only.')), help: t('BigQuery dataset that receives routed entries. It is created on first use.') },
      { path: ['routing', 'dataset_location'], label: t('Dataset location'), mono: true, placeholder: t('Audit dataset location'), emptyLabel: t('Audit dataset location'), check: (v) => (/^([A-Za-z][A-Za-z0-9-]{1,40})?$/.test(v) ? '' : t('Enter a BigQuery location such as US, EU or a region, or leave it empty.')), help: t('Empty = the location of the audit log dataset.') },
      { path: ['routing', 'sink_prefix'], label: t('Sink name prefix'), mono: true, check: (v) => (/^[a-z][a-z0-9_-]{0,30}$/.test(v) ? '' : t('Start with a lowercase letter and use up to 31 lowercase letters, digits, "-" or "_".')), help: t('Log Router sinks whose names start with this prefix are managed here.') },
      { path: ['routing', 'retention_days'], label: t('Retention (days)'), type: 'number', min: 0, max: 3650, integer: true, range: true, help: t('Partition expiration of routed tables. 0 = keep data indefinitely.') },
      { heading: t('Volume') },
      { path: ['routing', 'sample_percent'], label: t('Sample (%)'), type: 'number', min: 0.01, max: 100, step: 0.01, range: true, help: t('Share of entries routed, sampled by insert ID. 100 = every entry.') },
      { path: ['routing', 'min_severity'], label: t('Minimum severity'), type: 'select', options: [{ value: '', label: t('Any severity') }].concat(SEVERITIES.map((s) => ({ value: s, label: t('{severity} and above', { severity: s }) }))), help: t('Entries below this severity are not routed.') },
      { path: ['routing', 'exclusion_filters'], label: t('Exclusion filters'), type: 'lines', mono: true, rows: 3, wide: true, maxItems: 20, placeholder: 'httpRequest.requestUrl:"/healthz"', help: t('One Cloud Logging filter per line. Matching entries are never routed, for example health checks.') },
      { heading: t('Budgets') },
      { path: ['routing', 'daily_budget_gb'], label: t('Daily budget for all routes (GiB)'), type: 'number', min: 0, max: 1e6, step: 'any', range: true, help: t('GiB per local day for all routes together; 0 = unlimited.') },
      { path: ['routing', 'sink_daily_gb'], label: t('Daily budget per route (GiB)'), type: 'number', min: 0, max: 1e6, step: 'any', range: true, help: t('Default GiB per local day for each route; a route can set its own. 0 = unlimited.') },
      { path: ['routing', 'over_budget_action'], label: t('When over budget'), type: 'select', options: [{ value: 'pause', label: t('Pause the route') }, { value: 'alert', label: t('Alert only') }], help: t('Pausing disables the sink, so no more entries are billed that day.') },
      { path: ['routing', 'auto_resume'], label: t('Resume automatically'), type: 'switch', help: t('Paused routes resume at the start of the next local day.') },
      { path: ['routing', 'max_sinks'], label: t('Maximum routes'), type: 'number', min: 1, max: 200, integer: true, range: true, help: t('Log Router sinks that this workspace may create.') },
      { path: ['routing', 'follow_groups'], label: t('Follow log groups'), type: 'switch', help: t('Logs that join a routed group later are added to its route while the volume stays within budget.') },
      { path: ['routing', 'notify_webhook_url'], label: t('Notification webhook'), mono: true, wide: true, placeholder: 'https://chat.googleapis.com/...', check: (v) => (!v || isHttpsUrl(v) ? '' : t('Enter an https address or leave it empty.')), tip: t('Slack or Google Chat webhook (https) notified when a route is paused or over budget. Empty = no notifications.') },
    ],
  }));
}

function access(ctx, panel, data, editable) {
  const s = session();
  const sec = getPath(data.effective, ['security']) || {};
  const google = s.authMode === 'google';
  panel.append(card({
    title: t('Current session'),
    body: kv([
      [t('Signed in as'), s.email || DASH],
      [t('Role'), s.role === 'admin' ? badge(t('Administrator'), 'accent', { size: 'sm' }) : badge(t('Viewer'), 'neutral', { size: 'sm' })],
      [t('Authentication'), { google: t('Google sign-in (approved accounts only)'), iap: t('Identity-Aware Proxy (verified JWT)'), local: t('Local development') }[s.authMode] || s.authMode],
      [t('Configured mode'), h('span', { class: 'mono' }, sec.auth_mode || DASH)],
      google ? [t('Session length'), t('{n} hours', { n: sec.session_hours || 12 })] : [t('IAP audience'), sec.iap_audience ? h('span', { class: 'mono' }, sec.iap_audience) : t('Not configured')],
    ]),
  }));
  if (isAdmin()) {
    panel.append(accessMembers(ctx, editable));
    panel.append(sectionForm(ctx, {
      title: t('Privacy'), subtitle: t('Applies to every viewer account.'), section: 'security', data, editable,
      fields: [{ path: ['mask_pii_for_viewers'], label: t('Mask personal data for viewers'), type: 'switch', help: t('Hide user emails, prompt text and file names from viewers.') }],
    }));
    return;
  }
  panel.append(sectionForm(ctx, {
    title: t('Access control'), subtitle: t('Administrators can change settings and run governance actions. Everyone admitted by Identity-Aware Proxy is a viewer.'), section: 'security', data, editable,
    fields: [
      { path: ['admins'], label: t('Administrators'), type: 'textarea', asList: true, mono: true, rows: 4, help: t('One email or *@domain.com pattern per line. Administrators defined in the deployment configuration always remain.') },
      { path: ['mask_pii_for_viewers'], label: t('Mask personal data for viewers'), type: 'switch', help: t('Hide user emails, prompt text and file names from viewers.') },
    ],
  }));
}

const MEMBER_RE = /^(?:\*|(?:[A-Za-z0-9._%+\-']+|\*)@[A-Za-z0-9.-]+\.[A-Za-z]{2,})$/;
const ACCOUNT_ID_RE = /^[a-z0-9][a-z0-9._@\-]{1,127}$/;

export function parseMemberTokens(raw) {
  return [...new Set(String(raw || '').split(/[,;\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean))];
}

/** The client-side copy of the server password policy (auth.check_password_policy): 8-256 characters, not blank,
 *  not the account ID (or its e-mail local part). Returns the error text, or '' when the password is acceptable. */
export function passwordPolicyError(pw, accountId) {
  const value = String(pw || '');
  if (value.length < 8 || value.length > 256) return t('Password must be at least 8 characters.');
  if (!value.trim()) return t('Password must not be blank.');
  const norm = value.trim().toLowerCase();
  const id = String(accountId || '').trim().toLowerCase();
  if (id && (norm === id || (id.includes('@') && norm === id.split('@')[0]))) return t('Password cannot be the same as the account ID.');
  return '';
}

/**
 * Self-service password change for the signed-in ID/password account (account menu > Change password; QA WS4-03).
 * POST /api/v1/auth/change-password verifies the current password, applies the same policy as the server (8+
 * characters, not the account ID), signs out every other session of the account and keeps this one signed in.
 */
export function openChangePasswordDialog(account) {
  const accountId = String((account && account.email) || '');
  const mk = (label, auto) => textInput({ value: '', type: 'password', attrs: { 'aria-label': label, autocomplete: auto, maxlength: 256 } });
  const currentIn = mk(t('Current password'), 'current-password');
  const newIn = mk(t('New password'), 'new-password');
  const confirmIn = mk(t('Confirm password'), 'new-password');
  newIn.setAttribute('placeholder', t('At least 8 characters'));
  confirmIn.setAttribute('placeholder', t('Re-enter new password'));
  const errEl = h('div', { class: 'field-error', role: 'alert' });
  const saveBtn = button({ label: t('Change password'), variant: 'primary', icon: 'check' });
  const m = openModal({
    title: t('Change password'),
    subtitle: accountId,
    body: (el) => append(el, [
      field({ label: t('Current password'), control: currentIn }),
      field({ label: t('New password'), control: newIn, help: t('At least 8 characters, and not the same as the account ID.') }),
      field({ label: t('Confirm password'), control: confirmIn }),
      h('p', { class: 'cell-sub' }, t('Changing the password signs out every other session of this account. This browser stays signed in.')),
      errEl,
    ]),
    footer: (el) => append(el, [button({ label: t('Cancel'), onClick: () => m.close() }), saveBtn]),
  });
  const submit = async () => {
    errEl.textContent = '';
    const currentPassword = currentIn.value;
    const newPassword = newIn.value;
    if (!currentPassword) { errEl.textContent = t('Enter your current password.'); currentIn.focus(); return; }
    const problem = passwordPolicyError(newPassword, accountId);
    if (problem) { errEl.textContent = problem; newIn.focus(); return; }
    if (newPassword === currentPassword) { errEl.textContent = t('New password must be different from the current password.'); newIn.focus(); return; }
    if (newPassword !== confirmIn.value) { errEl.textContent = t('Passwords do not match.'); confirmIn.focus(); return; }
    setBusy(saveBtn, true, t('Saving'));
    try {
      const res = await api.post('/api/v1/auth/change-password', { currentPassword, newPassword, next: '/' });
      if (res && res.data && res.data.csrfToken) setCsrfToken(res.data.csrfToken);
      m.close();
      toast({ title: t('Password changed'), text: t('Other sessions of this account were signed out.'), tone: 'success', timeout: 6000 });
    } catch (e) {
      setBusy(saveBtn, false);
      showInlineWriteError(errEl, e);
      const msg = String((e && e.message) || '').toLowerCase();
      (msg.includes('current') ? currentIn : newIn).focus();
    }
  };
  saveBtn.addEventListener('click', submit);
  [currentIn, newIn, confirmIn].forEach((el) => el.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') submit(); }));
  setTimeout(() => currentIn.focus(), 60);
  return m;
}

function openPasswordModal(account, onSaved) {
  const pwInput = textInput({
    value: '',
    type: 'password',
    placeholder: t('At least 8 characters'),
    attrs: { 'aria-label': t('New password'), autocomplete: 'new-password', maxlength: 256, minlength: 8 },
  });
  const confirmInput = textInput({
    value: '',
    type: 'password',
    placeholder: t('Re-enter new password'),
    attrs: { 'aria-label': t('Confirm password'), autocomplete: 'new-password', maxlength: 256 },
  });
  const errEl = h('div', { class: 'field-error', role: 'alert' });
  const saveBtn = button({ label: t('Save password'), variant: 'primary', icon: 'check' });
  const cancelBtn = button({ label: t('Cancel'), variant: 'ghost' });

  const body = h('div', { class: 'stack' },
    // State-aware (QA WS4-09): only the bootstrap password is literally "admin"; a deployment normally sets a random
    // initial password in Secret Manager.
    account.defaultPassword ? banner({
      tone: 'warning',
      title: t('Initial password in use'),
      text: account.initialPasswordSource === 'default'
        ? t('This account currently uses the initial default password ("admin"). Set a custom password to secure it.')
        : t('This account still uses the initial password generated at deployment (stored in Secret Manager). Set a custom password to secure it.'),
    }) : null,
    field({ label: t('New password'), control: pwInput, help: t('At least 8 characters, and not the same as the account ID.') }),
    field({ label: t('Confirm password'), control: confirmInput }),
    errEl,
    h('div', { class: 'row', style: 'justify-content:flex-end;gap:8px;margin-top:8px' }, cancelBtn, saveBtn));

  const d = openDrawer({
    title: account.hasPassword ? t('Change password') : t('Set password'),
    subtitle: account.email,
    content: body,
    width: 440,
  });

  cancelBtn.addEventListener('click', () => d.close());
  saveBtn.addEventListener('click', async () => {
    errEl.textContent = '';
    const pw = pwInput.value;
    const cf = confirmInput.value;
    const pwProblem = passwordPolicyError(pw, account.email);
    if (pwProblem) {
      errEl.textContent = pwProblem;
      pwInput.focus();
      return;
    }
    if (pw !== cf) {
      errEl.textContent = t('Passwords do not match.');
      confirmInput.focus();
      return;
    }
    setBusy(saveBtn, true, t('Saving'));
    try {
      const res = await api.post('/api/v1/access/users', {
        email: account.email,
        role: account.role || 'viewer',
        password: pw,
      });
      toast({ title: t('Password updated'), text: account.email, tone: 'success' });
      d.close();
      if (onSaved) onSaved(res.data);
    } catch (e) {
      setBusy(saveBtn, false);
      showInlineWriteError(errEl, e);
    }
  });
  pwInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') saveBtn.click(); });
  confirmInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') saveBtn.click(); });
  setTimeout(() => pwInput.focus(), 60);
}

/** Content of one sign-in method row: icon, title with status, a one-line summary, actions, and an expandable detail. */
function methodRow({ iconName, title, state, tip, desc, facts, actions, detail }) {
  return [
    h('div', { class: 'access-method-head' },
      h('span', { class: 'access-method-icon', 'aria-hidden': 'true' }, icon(iconName, { size: 16 })),
      h('div', { class: 'access-method-text' },
        h('div', { class: 'access-method-title' }, h('span', null, title), state, infoTip(tip, { size: 12 })),
        desc ? h('div', { class: 'access-method-desc' }, desc) : null,
        facts || null),
      actions && actions.length ? h('div', { class: 'access-method-actions' }, actions) : null),
    detail || null,
  ];
}

/** Show/hide toggle for a detail area (aria-expanded on the button, label swaps while open). */
function detailToggle(detail, { label, openLabel, iconName, variant = 'ghost', onOpen } = {}) {
  const btn = button({ label, icon: iconName || null, iconRight: iconName ? null : 'chevron-down', size: 'sm', variant, cls: iconName ? '' : 'btn-disclosure' });
  const textNode = [...btn.childNodes].find((n) => n.nodeType === Node.TEXT_NODE);
  const sync = () => {
    btn.setAttribute('aria-expanded', detail.hidden ? 'false' : 'true');
    if (textNode) textNode.textContent = detail.hidden ? label : (openLabel || label);
  };
  btn.addEventListener('click', () => {
    detail.hidden = !detail.hidden;
    sync();
    if (!detail.hidden && onOpen) onOpen();
  });
  sync();
  return btn;
}

/** Approved accounts (ID/Password & Google OAuth), roles, pending requests and sign-in methods (administrators only). */
export function accessMembers(ctx = {}, editable = true) {
  const signal = ctx && ctx.signal;
  const inDrawer = Boolean(ctx && ctx.inDrawer);
  const rerender = (ctx && ctx.rerender) || (() => {});
  const markChanged = (ctx && typeof ctx.onChanged === 'function') ? ctx.onChanged : (() => {});
  const requestsSlot = h('div', { class: 'access-requests' });
  const googleSlot = h('div', { class: 'access-method', hidden: true });
  const oauthSlot = h('div', { class: 'access-method', hidden: true });
  let lastOauth = null;   // data.oauth of the last response (IAP texts point to it when a client can be connected)
  const tableSlot = h('div', { class: 'access-table-slot' }, skeleton('table'));
  const formError = h('div', { class: 'field-error', role: 'alert' });
  const emailInput = textInput({
    value: '',
    placeholder: 'viewer1, user@example.com, *@domain.com',
    mono: true,
    attrs: { 'aria-label': t('Account ID, email or domain'), autocomplete: 'off', spellcheck: 'false', maxlength: 2000, disabled: !editable || null },
  });
  const passwordInput = textInput({
    value: '',
    type: 'password',
    placeholder: t('Required for ID sign-in (8+ characters)'),
    attrs: { 'aria-label': t('Password'), autocomplete: 'new-password', maxlength: 256, disabled: !editable || null },
  });
  let newRole = 'viewer';
  const roleSelect = selectInput([{ value: 'viewer', label: t('Viewer') }, { value: 'admin', label: t('Administrator') }], 'viewer', (v) => { newRole = v; }, { 'aria-label': t('Role'), disabled: !editable || null });
  const addBtn = button({ label: t('Add'), icon: 'plus', variant: 'primary', disabled: !editable });
  const addForm = h('div', { class: 'access-add', hidden: !inDrawer },
    h('div', { class: 'access-add-row' },
      h('div', { class: 'access-add-email' }, field({ label: t('Account ID, email or domain'), control: emailInput })),
      h('div', { class: 'access-add-password' }, field({ label: t('Password'), control: passwordInput })),
      field({ label: t('Role'), control: roleSelect }),
      addBtn),
    h('span', { class: 'field-help' }, t('An ID with a password signs in on the login page. A Google email or *@domain signs in with Google.')),
    formError);
  const addToggle = !inDrawer && editable ? button({ label: t('Add account'), icon: 'plus', variant: 'primary', size: 'sm' }) : null;
  if (addToggle) {
    addToggle.setAttribute('aria-expanded', 'false');
    addToggle.addEventListener('click', () => {
      addForm.hidden = !addForm.hidden;
      addToggle.setAttribute('aria-expanded', addForm.hidden ? 'false' : 'true');
      if (!addForm.hidden) setTimeout(() => emailInput.focus(), 30);
    });
  }
  const accounts = card({
    title: inDrawer ? null : t('Accounts'),
    subtitle: inDrawer ? null : t('Administrators can change settings; viewers have read-only access.'),
    actions: addToggle,
    body: h('div', { class: 'access-body' }, requestsSlot, editable ? addForm : null, tableSlot),
  });
  const methods = inDrawer || (ctx && ctx.hideMethods) ? null : card({
    title: t('Sign-in methods'),
    subtitle: t('How approved Google accounts reach this dashboard.'),
    flush: true,
    body: h('div', { class: 'access-methods' }, googleSlot, oauthSlot),
  });
  if (methods) methods.hidden = true;
  const root = h('div', { class: 'stack' }, accounts, methods);
  root.emailInput = emailInput;

  const apply = (data) => {
    renderOauth(data);
    renderGoogle(data);
    if (methods) methods.hidden = googleSlot.hidden && oauthSlot.hidden;
    renderRequests(data);
    renderTable(data);
  };

  const post = async (path, payload, okTitle, btn) => {
    if (btn) setBusy(btn, true);
    try {
      const res = await api.post(path, payload);
      if (okTitle) toast({ title: okTitle, tone: 'success', timeout: 2600 });
      apply(res.data);
      markChanged();
      const reported = reportIap(res.data && res.data.iapResults);
      if (!okTitle && !reported) toast({ title: t('Google sign-in is already allowed'), text: t('Identity-Aware Proxy already admits every approved Google account.'), tone: 'success', timeout: 4000 });
      return true;
    } catch (e) {
      if (btn) setBusy(btn, false);
      toast({ title: t('The change was not applied'), text: errorText(e), tone: 'danger' });
      return false;
    }
  };

  /** Toasts for what IAP did with approved Google accounts (POST responses carry iapResults). */
  function reportIap(results) {
    if (!Array.isArray(results) || !results.length) return false;
    const by = {};
    results.forEach((r) => { (by[r.result] = by[r.result] || []).push(r.entry); });
    const list = (arr) => (arr.length > 3 ? t('{names} and {n} more', { names: arr.slice(0, 3).join(', '), n: arr.length - 3 }) : arr.join(', '));
    let shown = false;
    if (by.added) {
      toast({ tone: 'success', title: t('Google sign-in allowed at IAP'), text: t('{list} can now pass Identity-Aware Proxy. It can take a few minutes to apply.', { list: list(by.added) }), timeout: 7000 });
      shown = true;
    }
    if (by.rejected) {
      const text = lastOauth && lastOauth.canConnect
        ? t('Domain restricted sharing does not allow {list} at IAP. Connect a Google OAuth client below so they can sign in with Google, or set a password for ID and password sign-in.', { list: list(by.rejected) })
        : t('Domain restricted sharing does not allow {list}, so Google sign-in stops at the IAP page. Set a password so they can sign in with ID and password.', { list: list(by.rejected) });
      toast({ tone: 'danger', title: t('Google sign-in blocked by an organization policy'), text, timeout: 14000 });
      shown = true;
    }
    if (by.denied) {
      toast({ tone: 'warning', title: t('IAP access was not changed'), text: t('The dashboard service account needs IAP Policy Admin (roles/iap.admin). Deploy again or grant the role, then select Sync approved accounts.'), timeout: 14000 });
      shown = true;
    }
    if (by.invalid) {
      toast({ tone: 'warning', title: t('Google account or domain not found'), text: t('IAP did not accept {list}. Check the spelling.', { list: list(by.invalid) }), timeout: 9000 });
      shown = true;
    }
    if (by.failed) {
      toast({ tone: 'warning', title: t('IAP access was not changed'), text: t('Changing IAP access for {list} failed. Select Sync approved accounts to try again.', { list: list(by.failed) }), timeout: 9000 });
      shown = true;
    }
    return shown;
  }

  /** Google sign-in through Identity-Aware Proxy: who IAP admits, the OAuth client rule, and allow / sync actions. */
  function renderGoogle(data) {
    const g = data && data.google;
    if (!methods || !g || !g.enabled) { mount(googleSlot); googleSlot.hidden = true; return; }
    const wasOpen = googleSlot.querySelector('.access-method-detail:not([hidden])') !== null;
    googleSlot.hidden = false;
    const named = (g.domains || []).length + (g.users || []).length + (g.groups || []).length;
    let state;
    if (g.error) state = badge(t('Could not check'), 'warning', { size: 'sm' });
    else if (g.open) state = badge(t('Whole organization'), 'success', { size: 'sm' });
    else if (named) state = badge(t('{n} allowed', { n: named }), 'info', { size: 'sm' });
    else state = badge(t('Nobody can sign in with Google'), 'danger', { size: 'sm' });

    const chips = [];
    if (g.open) chips.push(chip(t('Every Google account of the organization'), { title: 'allAuthenticatedUsers' }));
    (g.domains || []).forEach((d) => chips.push(chip(`@${d}`, { title: `domain:${d}` })));
    (g.users || []).forEach((u) => chips.push(chip(u, { title: `user:${u}` })));
    (g.groups || []).forEach((gr) => chips.push(chip(t('Group {name}', { name: gr }), { title: `group:${gr}` })));

    let oauthText;
    const canConnect = Boolean(lastOauth && lastOauth.canConnect);
    if (g.oauth === 'custom') {
      oauthText = t('A custom OAuth client is set on IAP: accounts outside your organization can also sign in when IAP admits them.');
    } else if (g.orgDomain) {
      oauthText = canConnect
        ? t('IAP uses the Google-managed OAuth client: only accounts of your organization ({domain}) can sign in with Google here. For accounts of other organizations and personal accounts (partners, Gmail), connect a Google OAuth client below or give them an ID and password.', { domain: g.orgDomain })
        : t('IAP uses the Google-managed OAuth client: only accounts of your organization ({domain}) can sign in with Google. Accounts of other organizations and personal accounts (partners, Gmail) stop at the IAP page; give them an ID and password.', { domain: g.orgDomain });
    } else {
      oauthText = canConnect
        ? t('IAP uses the Google-managed OAuth client: only accounts of this project\'s organization can sign in with Google here. For accounts of other organizations and personal accounts (partners, Gmail), connect a Google OAuth client below or give them an ID and password.')
        : t('IAP uses the Google-managed OAuth client: only accounts of this project\'s organization can sign in with Google. Accounts of other organizations and personal accounts (partners, Gmail) stop at the IAP page; give them an ID and password.');
    }
    let desc;
    if (g.oauth === 'custom') desc = t('Approved accounts of any organization can sign in with Google.');
    else if (g.orgDomain) desc = t('Accounts of {domain} can sign in with Google.', { domain: g.orgDomain });
    else desc = t('Accounts of this organization can sign in with Google.');

    const recheck = button({ icon: 'refresh', size: 'sm', variant: 'ghost', title: t('Check again') });
    recheck.addEventListener('click', () => load(true, recheck));
    const syncBtn = editable ? button({ label: t('Sync approved accounts'), icon: 'user-check', size: 'sm' }) : null;
    if (syncBtn) syncBtn.addEventListener('click', () => post('/api/v1/access/iap/sync', {}, null, syncBtn));
    const allowInput = textInput({ value: '', placeholder: 'example.com, user@example.com', mono: true, attrs: { 'aria-label': t('Domain or Google account'), autocomplete: 'off', spellcheck: 'false', maxlength: 254 } });
    const allowBtn = button({ label: t('Allow Google sign-in'), icon: 'plus', size: 'sm' });
    allowBtn.addEventListener('click', async () => {
      const value = allowInput.value.trim();
      if (!value) { allowInput.focus(); return; }
      const done = await post('/api/v1/access/iap', { member: value }, null, allowBtn);
      if (done) { setBusy(allowBtn, false); allowInput.value = ''; }
    });
    allowInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') allowBtn.click(); });
    const errBanner = g.error ? banner({
      tone: 'warning',
      title: t('IAP access could not be read'),
      text: g.error === 'denied'
        ? t('The dashboard service account needs IAP Policy Admin (roles/iap.admin) on the IAP-protected service. Deploy again or grant the role.')
        : t('Try again in a moment.'),
    }) : null;
    const detail = h('div', { class: 'access-method-detail', hidden: !wasOpen && !g.error },
      errBanner,
      h('div', { class: 'access-allow-list' }, h('span', { class: 'field-help' }, t('Can sign in with Google:')), chips.length ? chips : h('span', { class: 'text-muted' }, t('Nobody yet'))),
      editable ? h('div', { class: 'access-inline' }, allowInput, allowBtn) : null,
      editable ? h('span', { class: 'field-help' }, t('Allow your company domain once: its accounts can then sign in with Google, and accounts that are not approved yet appear as access requests. Changes can take a few minutes to apply.')) : null,
      syncBtn ? h('div', null, syncBtn) : null);
    const manage = detailToggle(detail, { label: t('Manage'), openLabel: t('Hide') });
    mount(googleSlot, methodRow({
      iconName: 'shield',
      title: t('Google sign-in (Identity-Aware Proxy)'),
      state,
      tip: oauthText,
      desc,
      actions: [recheck, manage],
      detail,
    }));
  }

  /** Google OAuth client of this project: every approved Google account can sign in, including accounts of other
   *  organizations (partners, affiliates, Gmail). Connected here without redeploying; the secret goes to Secret Manager. */
  function renderOauth(data) {
    const o = (data && data.oauth) || null;
    lastOauth = o;
    if (!methods || !o || !o.available) { mount(oauthSlot); oauthSlot.hidden = true; return; }
    oauthSlot.hidden = false;
    const project = ((store.boot && store.boot.workspace) || {}).projectId || '';
    const consoleUrl = (page) => `https://console.cloud.google.com/auth/${page}${project ? `?project=${encodeURIComponent(project)}` : ''}`;
    const redirect = o.redirectUri || `${location.origin}/auth/google/callback`;
    const deployment = o.active && o.source === 'deployment';

    let state;
    if (o.secretUnreadable) state = badge(t('Secret unreadable'), 'warning', { size: 'sm' });
    else if (deployment) state = badge(t('Set by the deployment'), 'info', { size: 'sm' });
    else if (o.active) state = badge(t('Connected'), 'success', { size: 'sm' });
    else state = badge(t('Not connected'), 'neutral', { size: 'sm' });

    let text;
    if (deployment) text = t('Google sign-in uses the OAuth client set by the deployment (GOOGLE_OAUTH_CLIENT_ID): every approved Google account can sign in, including accounts of other organizations.');
    else if (o.active) text = t('Google sign-in uses this OAuth client: every approved Google account can sign in, including accounts of other organizations (partners, affiliates, Gmail). Approve people in the account list below.');
    else if (!o.canConnect) text = t('Deploy again with scripts/deploy.sh to connect an OAuth client here. It lets approved accounts of other organizations (partners, affiliates, Gmail) sign in with Google.');
    else if (o.bridge) text = t('Google sign-in goes through Identity-Aware Proxy, which admits accounts of your organization only. Connect an OAuth client of this project so approved accounts of other organizations (partners, affiliates, Gmail) can sign in with Google too. No redeployment is needed.');
    else text = t('Google sign-in is off: people sign in with an ID and password. Connect an OAuth client of this project so approved Google accounts, including accounts of other organizations, can sign in with Google. No redeployment is needed.');
    let desc;
    if (o.active) desc = t('Approved accounts of any organization can sign in with Google.');
    else if (!o.canConnect) desc = t('Redeploy with scripts/deploy.sh to connect a client here.');
    else desc = t('Connect to let partner and personal Google accounts sign in.');

    const unreadable = o.secretUnreadable ? banner({
      tone: 'warning',
      title: t('The OAuth client secret cannot be read'),
      text: o.bridge
        ? t('Secret Manager did not return the connected client\'s secret, so Google sign-in goes through Identity-Aware Proxy for now. Connect the client again with its client secret.')
        : t('Secret Manager did not return the connected client\'s secret, so Google sign-in is off for now. Connect the client again with its client secret.'),
    }) : null;

    const facts = o.clientId || o.connectedAt ? h('div', { class: 'access-method-desc' },
      o.clientId ? h('span', { class: 'cell-mono', style: { wordBreak: 'break-all' } }, o.clientId) : null,
      o.clientId && o.connectedAt ? ' \u00b7 ' : null,
      o.connectedAt ? t('Connected by {who}, {when}', { who: o.connectedBy || DASH, when: fmt.dateTime(o.connectedAt) }) : null) : null;

    // Connect form: console steps, the redirect URI to register, then the client ID and secret (checked by Google).
    const idInput = textInput({ value: '', placeholder: '123456789012-abc123.apps.googleusercontent.com', mono: true, attrs: { 'aria-label': t('Client ID'), autocomplete: 'off', spellcheck: 'false', maxlength: 200 } });
    const secretInput = textInput({ value: '', type: 'password', placeholder: 'GOCSPX-…', mono: true, attrs: { 'aria-label': t('Client secret'), autocomplete: 'off', spellcheck: 'false', maxlength: 200 } });
    const formErr = h('div', { class: 'field-error', role: 'alert' });
    const connectBtn = button({ label: t('Connect'), icon: 'key', variant: 'primary' });
    const link = (page, label) => h('a', { href: consoleUrl(page), target: '_blank', rel: 'noopener noreferrer' }, label, ' ', icon('external', { size: 12 }));
    const steps = h('ol', { class: 'access-steps' },
      h('li', null, t('Branding: enter an app name (for example the dashboard name) and a support email, then save.'), ' ', link('branding', t('Open Branding'))),
      h('li', null, t('Audience: choose External, then select Publish app so the status is In production.'), ' ', link('audience', t('Open Audience')),
        h('div', { class: 'field-help' }, t('Internal admits your organization only, and Testing admits listed test users only. Only the basic sign-in scopes (email, profile) are used, so Google verification is not needed.'))),
      h('li', null, t('Clients: Create client, application type Web application, add the redirect URI below under Authorized redirect URIs, then Create. Copy the client ID and client secret (the secret is shown only once).'), ' ', link('clients', t('Open Clients'))));
    const form = h('div', { class: 'access-method-detail', hidden: true },
      unreadable,
      steps,
      field({ label: t('Authorized redirect URI'), control: codeBlock(redirect, { wrap: true }), help: t('Register exactly this address on the client.') }),
      h('div', { class: 'row wrap', style: { alignItems: 'flex-end' } },
        h('div', { style: { flex: '1 1 320px', minWidth: '0' } }, field({ label: t('Client ID'), control: idInput })),
        h('div', { style: { flex: '1 1 220px', minWidth: '0' } }, field({ label: t('Client secret'), control: secretInput })),
        connectBtn),
      h('span', { class: 'field-help' }, t('Google checks the client ID, the secret and the redirect URI before anything changes. The secret is kept in Secret Manager ({secret}) and is not shown again.', { secret: o.secret || 'Secret Manager' })),
      formErr);
    if (o.secretUnreadable) form.hidden = false;
    connectBtn.addEventListener('click', async () => {
      formErr.textContent = '';
      const clientId = idInput.value.trim();
      const clientSecret = secretInput.value.trim();
      if (!clientId) { idInput.focus(); return; }
      if (!clientSecret) { secretInput.focus(); return; }
      setBusy(connectBtn, true);
      try {
        const res = await api.post('/api/v1/access/oauth', { clientId, clientSecret });
        secretInput.value = '';
        toast({ tone: 'success', title: t('Google OAuth client connected'), text: t('Approved Google accounts, including accounts of other organizations, can now sign in with Google. Every dashboard instance switches within about 30 seconds.'), timeout: 9000 });
        apply(res.data);
        markChanged();
      } catch (e) {
        setBusy(connectBtn, false);
        showInlineWriteError(formErr, e);
      }
    });
    [idInput, secretInput].forEach((el) => el.addEventListener('keydown', (e) => { if (e.key === 'Enter') connectBtn.click(); }));

    const actions = [];
    if (editable && o.canConnect) {
      const replace = o.active || o.secretUnreadable;
      actions.push(detailToggle(form, {
        label: replace ? t('Replace client') : t('Connect'),
        openLabel: t('Hide'),
        iconName: replace ? 'edit' : 'plus',
        variant: replace ? 'ghost' : 'secondary',
        onOpen: () => setTimeout(() => idInput.focus(), 30),
      }));
    }
    if (editable && !deployment && (o.active || o.secretUnreadable)) {
      const off = button({ label: t('Disconnect'), size: 'sm', variant: 'ghost' });
      off.addEventListener('click', async () => {
        const ok = await confirmDialog({
          title: t('Disconnect the OAuth client'),
          message: o.bridge
            ? t('Google sign-in goes back to Identity-Aware Proxy, which admits accounts of your organization only: accounts of other organizations can no longer sign in with Google. The stored client secret is deleted.')
            : t('Google sign-in stops and people sign in with an ID and password. The stored client secret is deleted.'),
          confirmLabel: t('Disconnect'),
          tone: 'danger',
        });
        if (ok) await post('/api/v1/access/oauth/delete', {}, t('Google OAuth client disconnected'), off);
      });
      actions.push(off);
    }

    mount(oauthSlot, methodRow({
      iconName: 'key',
      title: t('Google OAuth client'),
      state,
      tip: text,
      desc,
      facts,
      actions,
      detail: editable && o.canConnect ? form : unreadable,
    }));
  }

  function iapBadge(u) {
    if (!u.iap) return null;
    if (u.iap === 'covered') return null; // the normal case needs no extra label
    if (u.iap === 'unknown') return badge(t('IAP not checked'), 'neutral', { size: 'sm' });
    if (u.iapLast && u.iapLast.result === 'rejected') {
      const title = lastOauth && lastOauth.canConnect
        ? t('Domain restricted sharing does not allow this account at IAP. Connect a Google OAuth client above, or set a password for ID and password sign-in.')
        : t('Domain restricted sharing does not allow this account at IAP. Set a password for ID and password sign-in.');
      return badge(t('Blocked by organization policy'), 'danger', { size: 'sm', title });
    }
    return badge(t('Not allowed at IAP'), 'warning', { size: 'sm', title: t('Google sign-in stops at the IAP page. Select Sync approved accounts.') });
  }

  addBtn.addEventListener('click', async () => {
    formError.textContent = '';
    const members = parseMemberTokens(emailInput.value);
    const pw = passwordInput.value;
    const hasPw = Boolean(pw && pw.trim());
    if (!members.length) {
      formError.textContent = t('Enter an account ID, email address, or *@domain pattern.');
      emailInput.focus();
      return;
    }
    const pwProblem = hasPw ? members.map((m) => passwordPolicyError(pw, m)).find(Boolean) : '';
    if (pwProblem) {
      formError.textContent = pwProblem;
      passwordInput.focus();
      return;
    }
    const invalid = members.find((m) => {
      if (m === '*' && (newRole === 'admin' || hasPw)) return true;
      if (m.startsWith('*@') && hasPw) return true;
      if (MEMBER_RE.test(m)) return false;
      if (hasPw && ACCOUNT_ID_RE.test(m)) return false;
      return true;
    });
    if (invalid) {
      const needsPw = ACCOUNT_ID_RE.test(invalid) && !MEMBER_RE.test(invalid) && !hasPw;
      formError.textContent = needsPw
        ? t('Enter a password (at least 8 characters) when creating a non-email account ID like "{id}".', { id: invalid })
        : t('Enter a valid account ID (with password), email address, or *@domain pattern.');
      if (needsPw) passwordInput.focus();
      else emailInput.focus();
      return;
    }
    if (members.includes('*')) {
      const ok = await confirmDialog({
        title: t('Approve every Google account'),
        message: t('Any signed-in Google account will be able to access this dashboard as {role}. Continue?', { role: newRole === 'admin' ? t('Administrator') : t('Viewer') }),
        confirmLabel: t('Approve'),
        tone: 'danger',
      });
      if (!ok) return;
    }
    const domainEntries = members.filter((m) => m.startsWith('*@'));
    if (domainEntries.length) {
      const ok = await confirmDialog({ title: t('Approve an entire domain'), message: t('Every Google account in {domain} will be able to sign in as {role}. Continue?', { domain: domainEntries.map((m) => m.slice(2)).join(', '), role: newRole === 'admin' ? t('Administrator') : t('Viewer') }), confirmLabel: t('Approve domain') });
      if (!ok) return;
    }
    const payload = members.length === 1 ? { email: members[0], role: newRole } : { emails: members, role: newRole };
    if (hasPw) payload.password = pw;
    const done = await post('/api/v1/access/users', payload, hasPw ? t('Account saved with password') : t('Account approved'), addBtn);
    if (done) { setBusy(addBtn, false); emailInput.value = ''; passwordInput.value = ''; }
  });
  emailInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') addBtn.click(); });
  passwordInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') addBtn.click(); });

  function renderRequests(data) {
    const list = (data && data.requests) || [];
    if (!list.length) { mount(requestsSlot); return; }
    mount(requestsSlot,
      h('div', { class: 'access-requests-head' }, icon('user-check', { size: 15 }), h('strong', null, t('Pending access requests')), badge(String(list.length), 'warning', { size: 'sm' })),
      h('ul', { class: 'access-request-list' }, list.map((r) => {
        const viewerBtn = button({ label: t('Approve as viewer'), size: 'sm', variant: 'primary', disabled: !editable });
        const adminBtn = button({ label: t('Approve as administrator'), size: 'sm', disabled: !editable });
        const dismissBtn = button({ label: t('Dismiss'), size: 'sm', variant: 'ghost', disabled: !editable });
        viewerBtn.addEventListener('click', () => post('/api/v1/access/users', { email: r.email, role: 'viewer' }, t('Account approved'), viewerBtn));
        adminBtn.addEventListener('click', async () => {
          const ok = await confirmDialog({ title: t('Grant administrator role'), message: t('{email} will be able to change settings and run governance actions. Continue?', { email: r.email }), confirmLabel: t('Approve') });
          if (ok) post('/api/v1/access/users', { email: r.email, role: 'admin' }, t('Account approved'), adminBtn);
        });
        dismissBtn.addEventListener('click', () => post('/api/v1/access/requests/dismiss', { email: r.email }, t('Request dismissed'), dismissBtn));
        return h('li', { class: 'access-request' },
          h('div', { class: 'user-cell' }, h('span', { class: 'avatar', 'aria-hidden': 'true' }, initials(r.email)),
            h('div', { class: 'cell-stack' },
              h('span', { class: ['cell-main', 'truncate'], title: r.email }, r.name ? `${r.name}` : r.email),
              h('span', { class: ['cell-sub', 'truncate'] }, r.name ? `${r.email} \u00b7 ${fmt.dateTime(r.requestedAt)}` : fmt.dateTime(r.requestedAt)))),
          h('div', { class: 'access-request-actions' }, viewerBtn, adminBtn, dismissBtn));
      })));
  }

  function rowMenu(u, data) {
    const items = [];
    if (!u.pattern) items.push({ label: u.hasPassword ? t('Change password') : t('Set password'), iconName: 'lock', run: () => openPasswordModal(u, (updated) => { apply(updated); markChanged(); }) });
    if (u.canRemove) {
      items.push({
        label: t('Remove'), iconName: 'trash', danger: true,
        run: async () => {
          const ok = await confirmDialog({ title: t('Remove access'), message: u.pattern ? t('Accounts in {domain} will no longer be able to sign in unless they are approved individually.', { domain: u.email.slice(2) }) : t('{email} will be signed out immediately and will no longer be able to sign in.', { email: u.email }), confirmLabel: t('Remove'), tone: 'danger' });
          if (ok) post('/api/v1/access/users/delete', { email: u.email }, t('Access removed'));
        },
      });
    }
    if (!items.length) return null;
    const btn = h('button', {
      type: 'button', class: 'icon-btn', title: t('More actions'), 'aria-label': `${t('More actions')}: ${u.email}`, 'aria-haspopup': 'menu',
      onclick: (e) => openPopover(e.currentTarget, (close) => h('div', { role: 'menu' },
        items.map((it) => menuItem({ label: it.label, iconName: it.iconName, danger: it.danger, onClick: () => { close(); it.run(); } })))),
    }, icon('more', { size: 16 }));
    const quick = u.defaultPassword && !u.pattern
      ? button({ label: t('Set password'), icon: 'lock', size: 'xs', onClick: () => openPasswordModal(u, (updated) => { apply(updated); markChanged(); }) })
      : null;
    return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '4px' } }, quick, btn);
  }

  function renderTable(data) {
    const rows = (data && data.users) || [];
    mount(tableSlot, dataTable({
      rows,
      pageSize: 20,
      searchKeys: ['email'],
      emptyText: t('No approved accounts yet.'),
      columns: [
        {
          key: 'email', label: t('Account'),
          render: (u) => h('div', { class: 'user-cell' },
            u.pattern ? h('span', { class: 'avatar muted', 'aria-hidden': 'true' }, icon('globe', { size: 14 })) : h('span', { class: 'avatar', 'aria-hidden': 'true' }, initials(u.email)),
            h('div', { class: 'cell-stack' },
              h('span', { class: ['cell-main', 'truncate'], title: u.email },
                u.email,
                u.self ? h('span', { class: 'access-you' }, t('You')) : null),
              u.pattern
                ? h('span', { class: 'cell-sub' }, u.email === '*' ? t('Every Google account (Signed-in Viewer)') : t('Every account in this domain'))
                : null)),
        },
        {
          key: 'role', label: t('Role'), width: '132px',
          render: (u) => {
            if (!editable || !u.canChangeRole) return u.role === 'admin' ? badge(t('Administrator'), 'accent', { size: 'sm' }) : badge(t('Viewer'), 'neutral', { size: 'sm' });
            const sel = selectInput([{ value: 'viewer', label: t('Viewer') }, { value: 'admin', label: t('Administrator') }], u.role, async (v) => {
              if (v === 'admin') {
                const ok = await confirmDialog({ title: t('Grant administrator role'), message: t('{email} will be able to change settings and run governance actions. Continue?', { email: u.email }), confirmLabel: t('Approve') });
                if (!ok) { renderTable(data); return; }
              }
              const done = await post('/api/v1/access/users', { email: u.email, role: v }, t('Role updated'));
              if (!done) renderTable(data);
            }, { 'aria-label': t('Role for {email}', { email: u.email }), style: { minWidth: '112px' } });
            sel.classList.add('access-role');
            return sel;
          },
        },
        {
          key: 'source', label: t('Sign-in'), width: '170px',
          render: (u) => {
            let main;
            if (u.source === 'builtin') {
              main = badge(u.defaultPassword ? t('Initial password') : t('Built-in Admin'), u.defaultPassword ? 'warning' : 'neutral', { size: 'sm', dot: Boolean(u.defaultPassword), title: u.defaultPassword ? t('ID / Password login (initial password in Secret Manager)') : null });
            } else if (u.hasPassword) {
              main = badge(t('ID / Password'), 'neutral', { size: 'sm' });
            } else if (u.pattern) {
              main = badge(t('Google'), 'info', { size: 'sm' });
            } else {
              main = u.source === 'config'
                ? badge(t('Deployment config'), 'neutral', { size: 'sm', title: t('Defined in config.yaml or environment variables') })
                : badge(t('Google'), 'info', { size: 'sm' });
            }
            const gate = iapBadge(u);
            return gate ? h('div', { class: 'row wrap', style: { gap: '4px' } }, main, gate) : main;
          },
        },
        {
          key: 'lastLogin', label: t('Last sign-in'), width: '150px',
          render: (u) => (u.pattern ? h('span', { class: 'text-muted' }, DASH) : (u.lastLogin ? fmt.dateTime(u.lastLogin) : h('span', { class: 'text-muted' }, t('Never')))),
        },
        {
          key: 'actions', label: '', actions: true, sortable: false, width: '120px', align: 'right',
          render: (u) => (editable ? rowMenu(u, data) : null),
        },
      ],
    }));
  }

  const load = async (refresh = false, btn = null) => {
    if (btn) setBusy(btn, true);
    try {
      const res = await api.get('/api/v1/access', refresh ? { refresh: '1' } : null, signal ? { signal } : undefined);
      if (!signal || !signal.aborted) apply(res.data);
    } catch (err) {
      if (isAbort(err) || (signal && signal.aborted)) return;
      if (btn) setBusy(btn, false);
      mount(tableSlot, errorState(err, { onRetry: () => { mount(tableSlot, skeleton('table')); load(); rerender(); }, compact: true }));
    }
  };
  load();
  return root;
}

export function openAccessDrawer({ onChanged } = {}) {
  if (!requireAdmin(t('Add account / Manage access control'))) return;
  const controller = new AbortController();
  let changed = false;
  const block = accessMembers({ signal: controller.signal, inDrawer: true, rerender: () => {}, onChanged: () => { changed = true; } }, isAdmin());
  const d = openDrawer({
    title: t('Add account'),
    subtitle: t('Create ID/Password accounts, change passwords (including admin), or pre-register Google accounts.'),
    content: block,
    width: 880,
  });
  let notified = false;
  d.dialog.addEventListener('close', () => {
    controller.abort();
    if (changed && !notified && onChanged) {
      notified = true;
      onChanged();
    }
  });
  setTimeout(() => { if (block.emailInput) block.emailInput.focus(); }, 60);
}

function about(ctx, panel, data) {
  const b = store.boot;
  const p = data.persistence || {};
  panel.append(card({
    title: b.product.name,
    subtitle: serverText(b.product.tagline),
    body: kv([
      [t('Version'), h('span', { class: 'mono' }, b.product.version || DASH)],
      [t('Licensed to'), b.branding.organizationName || DASH],
      [t('Workspace project'), h('span', { class: 'mono' }, b.workspace.projectId || DASH)],
      [t('Cloud Run service'), b.deployment && b.deployment.service ? h('span', { class: 'mono' }, b.deployment.service) : t('Not running on Cloud Run')],
      [t('Revision'), b.deployment && b.deployment.revision ? h('span', { class: 'mono' }, b.deployment.revision) : null],
      [t('Settings storage'), `${p.backend || DASH}${p.location ? ` \u00b7 ${p.location}` : ''}`],
      [t('Durable'), p.durable ? badge(t('Yes'), 'success', { size: 'sm' }) : badge(t('No'), 'warning', { size: 'sm' })],
      [t('Last change'), p.updatedAt ? `${fmt.dateTime(p.updatedAt)}${p.updatedBy ? ` \u00b7 ${p.updatedBy}` : ''}` : null],
    ]),
  }));
  panel.append(card({
    title: t('Data handling'),
    body: h('div', { class: 'stack-sm muted' },
      h('p', null, t('The control plane reads data in place from your Google Cloud project. It does not copy logs or billing data to any external system.')),
      h('p', null, t('All queries run with the deployment service account and are restricted to read-only access, except explicitly confirmed governance actions on project IAM.')),
      h('p', null, t('Administrative actions are written to Cloud Logging (agy-admin admin_actions) for audit.'))),
  }));
}
