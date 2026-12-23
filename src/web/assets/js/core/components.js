/**
 * UI component kit. Every component renders through the safe DOM helpers.
 */
import { h, append, mount, debounce, downloadText, toCsv, copyText } from './dom.js';
import { icon } from './icons.js';
import { t, getLocale } from './i18n.js';
import { fmt, isNum, initials, DASH, parseDate, diffDays } from './format.js';
import { isAbort } from './api.js';
import {
  session, isAdmin, store, PRESETS, PRESET_LABELS, MAX_RANGE_DAYS, computeRange, availableMonthsFor, monthRange, today,
} from './state.js';
import { sparkline } from './charts.js';
import { countUpText, REDUCED_MOTION } from './motion.js';
import { noticeText, serverText } from './messages.js';

/* ------------------------------------------------------------------ layout */

/** The single-project filter of the workspace switcher, or null when every connected project is shown. */
function activeProjectFilter() {
  const ws = (store && store.boot && store.boot.workspace) || {};
  const projects = (Array.isArray(ws.projects) && ws.projects.length ? ws.projects : [ws.projectId]).filter(Boolean);
  const sel = store ? store.project : null;
  return sel && sel !== 'all' && projects.length > 1 && projects.includes(sel) ? { id: sel, total: projects.length } : null;
}

export function pageHeader({ title, desc, actions, project }) {
  const filter = project ? null : activeProjectFilter();
  // While one project is selected, a chip next to the title says so; pressing it shows every project again.
  const scopeChip = filter ? h('button', {
    type: 'button',
    class: 'scope-chip',
    'data-tip': t('Show all {n} connected projects', { n: filter.total }),
    'aria-label': `${t('Filtered to project: {id}', { id: filter.id })}. ${t('Show all {n} connected projects', { n: filter.total })}`,
    onclick: () => window.dispatchEvent(new CustomEvent('cp:clear-project')),
  }, icon('filter', { size: 12 }), h('span', null, filter.id), h('span', { class: 'scope-chip-x' }, icon('x', { size: 12 }))) : null;
  return h('div', { class: 'page-header' },
    h('div', { class: 'page-heading' },
      h('div', { class: 'page-title-row' },
        h('h1', { class: 'page-title' }, title),
        scopeChip),
      desc ? h('p', { class: 'page-desc' }, desc) : null),
    actions ? h('div', { class: 'page-actions' }, actions) : null);
}

/** Small "i" whose text shows as a tooltip (and is read by screen readers). */
export function infoTip(text, { size = 13 } = {}) {
  if (!text) return null;
  return h('span', { class: 'info-tip', 'data-tip': text, tabindex: 0, role: 'img', 'aria-label': text }, icon('info', { size }));
}

/**
 * Card subtitles stay one short line (period, scope). Explanatory sentences move into the (i) tooltip next to the
 * title so cards read as figures first, not paragraphs. Returns [shortLine, tooltipText].
 */
export function splitSubtitle(subtitle) {
  if (typeof subtitle !== 'string' || !subtitle) return [subtitle || null, null];
  const parts = subtitle.split(' \u00b7 ');
  // Sentences (explanations) move to the tooltip; dates, counts and scope labels stay visible.
  const isLong = (s) => {
    const x = s.trim();
    const sentence = /[.!?\u3002]$/.test(x) || /[.!?]\s+\S/.test(x) || /(니다|세요|습니다)$/.test(x);
    return (sentence && x.length > 24) || x.length > 72;
  };
  const keep = parts.filter((p) => !isLong(p));
  const tip = parts.filter((p) => isLong(p));
  return [keep.length ? keep.join(' \u00b7 ') : null, tip.length ? tip.join(' ') : null];
}

export function card({ title, subtitle, actions, body, footer, source, cls, flush, bordered, id }) {
  const bodyEl = h('div', { class: ['card-body', flush ? 'flush' : ''] });
  if (body) append(bodyEl, [body]);
  const hasHeader = Boolean(title || actions);
  const [subLine, subTip] = title ? splitSubtitle(subtitle) : [subtitle, null];
  const tipText = [subTip, source ? `${t('Data source')}: ${source}` : null].filter(Boolean).join('\n');
  // Explanations and the data source are reference detail: one (i) tooltip next to the title.
  const header = hasHeader ? h('div', { class: ['card-header', bordered ? 'bordered' : ''] },
    h('div', { class: 'card-heading' },
      title ? h('h3', { class: 'card-title' },
        h('span', { title: typeof title === 'string' ? title : null }, title),
        tipText ? infoTip(tipText, { size: 12 }) : null) : null,
      subLine ? h('p', { class: 'card-subtitle', title: typeof subLine === 'string' ? subLine : null }, subLine) : null),
    actions ? h('div', { class: 'card-actions' }, actions) : null) : null;
  const footSource = source && !title ? sourceNote(source) : null;
  const foot = (footer || footSource) ? h('div', { class: 'card-footer' },
    footSource || h('span'),
    footer || null) : null;
  const el = h('section', { class: ['card', cls], id: id || null }, header, bodyEl, foot);
  el.bodyEl = bodyEl;
  return el;
}

export function sourceNote(text) {
  return h('span', { class: 'card-source', title: text }, icon('database', { size: 12 }), h('span', null, text));
}

export function grid(children, cls = '') {
  return h('div', { class: ['grid', cls] }, children);
}

export function span(n, child) {
  child.classList.add(`span-${n}`);
  return child;
}

/* ------------------------------------------------------------------ primitives */

export function button({ label, icon: iconName, variant = 'secondary', size, onClick, disabled, title, type = 'button', cls, iconRight }) {
  const btn = h('button', {
    type,
    class: ['btn', `btn-${variant}`, size ? `btn-${size}` : '', !label ? 'btn-icon' : '', cls],
    title: title || null,
    'aria-label': !label ? (title || null) : null,
    disabled: disabled || null,
    onclick: onClick || null,
  }, iconName ? icon(iconName, { size: size === 'xs' ? 13 : 15 }) : null, label || null, iconRight ? icon(iconRight, { size: 14 }) : null);
  return btn;
}

export function iconButton(iconName, { title, onClick, bordered, size = 16 } = {}) {
  return h('button', { type: 'button', class: ['icon-btn', bordered ? 'bordered' : ''], title, 'aria-label': title, onclick: onClick }, icon(iconName, { size }));
}

export function setBusy(btn, busy, busyLabel) {
  if (!btn) return;
  if (busy) {
    if (!btn._origNodes) btn._origNodes = Array.from(btn.childNodes);
    btn.disabled = true;
    mount(btn, h('span', { class: 'spinner' }), busyLabel || btn.textContent);
  } else {
    btn.disabled = false;
    if (btn._origNodes) { mount(btn, btn._origNodes); btn._origNodes = null; }
  }
}

export function badge(text, tone = 'neutral', { dot = false, size, title } = {}) {
  return h('span', { class: ['badge', `badge-${tone}`, size === 'sm' ? 'sm' : ''], title: title || null },
    dot ? h('span', { class: ['dot', `dot-${tone}`] }) : null, text);
}

export function dot(tone = 'neutral') {
  return h('span', { class: ['dot', `dot-${tone}`] });
}

export function chip(text, { pressed, onClick, title } = {}) {
  if (onClick) {
    return h('button', { type: 'button', class: 'chip', 'aria-pressed': pressed ? 'true' : 'false', onclick: onClick, title: title || null }, text);
  }
  return h('span', { class: 'chip', title: title || null }, text);
}

export function progress(ratio, tone) {
  const pct = Math.max(0, Math.min(1, isNum(ratio) ? ratio : 0)) * 100;
  const fill = h('div', { class: ['progress-fill', tone || ''] });
  fill.style.setProperty('width', `${pct}%`);
  return h('div', { class: 'progress', role: 'progressbar', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': Math.round(pct) }, fill);
}

function hueOf(text) {
  let hsh = 0;
  const str = String(text || '');
  for (let i = 0; i < str.length; i += 1) hsh = ((hsh << 5) - hsh + str.charCodeAt(i)) | 0;
  return Math.abs(hsh) % 360;
}

export function avatar(text, cls = '') {
  const el = h('span', { class: ['avatar', 'tinted', cls], 'aria-hidden': 'true' }, initials(text));
  el.style.setProperty('--av-h', String(hueOf(text)));
  return el;
}

const KPI_ICON_RULES = [
  [/차단|정지|block|suspend|deny|거부/i, 'lock', 'rose'],
  [/비용|cost|spend|청구|금액|예산|budget|credit|크레딧|단가|price|과금/i, 'dollar', 'teal'],
  [/토큰|token/i, 'layers', 'violet'],
  [/오류|error|실패|fail|위반|violation|급증|spike/i, 'alert-triangle', 'rose'],
  [/armor|보안|security/i, 'shield', 'rose'],
  [/에이전트|agent/i, 'box', 'amber'],
  [/모델|model/i, 'cpu', 'sky'],
  [/프로젝트|project/i, 'folder', 'emerald'],
  [/그룹|group/i, 'users', 'indigo'],
  [/사용자|user|people|사람|seat|좌석|계정|account|라이선스|license/i, 'users', 'blue'],
  [/미할당|unassigned|unallocated/i, 'alert-circle', 'amber'],
  [/요청|request|호출|call|invocation|프롬프트|prompt|변경|change/i, 'activity', 'indigo'],
  [/비율|share|rate|coverage|커버리지|%/i, 'pie', 'sky'],
  [/게이트웨이|gateway|경로|route/i, 'share', 'indigo'],
  [/한도|cap\b|caps|limit|quota|쿼터/i, 'gauge', 'amber'],
  [/워크로드|workload|런타임|runtime|배포|deploy|리전|region/i, 'server', 'sky'],
  [/조치|action|필요|attention/i, 'alert-circle', 'amber'],
  [/정책|policy|보호|protected/i, 'shield-check', 'emerald'],
  [/활성|active|사용 중|in use/i, 'activity', 'emerald'],
  [/휴면|idle|폐기|deprecat|inactive|미사용/i, 'clock', 'amber'],
  [/생성|created|신규|new/i, 'plus', 'blue'],
  [/파일|file|업로드|upload|노트북|notebook/i, 'file-text', 'sky'],
  [/검사|scan|sanitize|operation|작업/i, 'shield-check', 'indigo'],
  [/시간|time|업데이트|updated|마감|close/i, 'clock', 'sky'],
];

function kpiIconFor(label) {
  const text = typeof label === 'string' ? label : '';
  for (const [re, ic, tone] of KPI_ICON_RULES) if (re.test(text)) return [ic, tone];
  return ['bar-chart', 'indigo'];
}

export function userCell(email, sub, { masked, compact } = {}) {
  const label = email || t('Unattributed');
  return h('div', { class: ['user-cell', compact ? 'compact' : ''] },
    email ? avatar(label) : h('span', { class: 'avatar muted', 'aria-hidden': 'true' }, icon('user', { size: 14 })),
    h('div', { class: 'cell-stack' },
      h('span', { class: ['cell-main', 'truncate'], title: label }, label),
      sub ? h('span', { class: ['cell-sub', 'truncate'], title: sub }, sub) : null,
      masked ? h('span', { class: 'cell-sub' }, t('Masked for viewer role')) : null));
}

/**
 * Compact identity cell. Service accounts render as "<name>" over "<kind> · <project>";
 * other principals render the full address over the kind. The full value stays in the tooltip.
 */
export function principalCell(principal, kind) {
  if (!principal) return h('span', { class: 'text-muted' }, DASH);
  const at = principal.indexOf('@');
  const domain = at > 0 ? principal.slice(at + 1) : '';
  if (domain.endsWith('.gserviceaccount.com')) {
    const scope = domain.replace(/(\.iam)?\.gserviceaccount\.com$/, '');
    return h('div', { class: 'cell-stack principal-cell', title: principal },
      h('span', { class: 'cell-main cell-mono truncate' }, principal.slice(0, at)),
      h('span', { class: 'cell-sub truncate' }, [kind, scope].filter(Boolean).join(' \u00b7 ')));
  }
  return h('div', { class: 'cell-stack principal-cell', title: principal },
    h('span', { class: 'cell-main cell-mono truncate' }, principal),
    kind ? h('span', { class: 'cell-sub' }, kind) : null);
}

/**
 * Fixed-order on/off tags for dense tables. items: [{ key, short, label }].
 * Keys present in `active` but unknown to `items` are appended so nothing is hidden.
 */
export function tagMatrix(items, active, { on = t('In use'), off = t('Not used') } = {}) {
  const used = new Set(active || []);
  const known = new Set(items.map((i) => i.key));
  const extra = [...used].filter((k) => !known.has(k)).map((k) => ({ key: k, short: String(k).slice(0, 3).toUpperCase(), label: String(k) }));
  return h('div', { class: 'surface-matrix', role: 'list' }, [...items, ...extra].map((it) => {
    const isOn = used.has(it.key);
    const text = `${it.label}: ${isOn ? on : off}`;
    return h('span', { class: ['surface-tag', isOn ? 'on' : ''], role: 'listitem', title: text, 'aria-label': text }, it.short);
  }));
}

export function tagLegend(items) {
  return items.map((i) => `${i.short} = ${i.label}`).join('  \u00b7  ');
}

/** Multi-value cell: first item plus a "+N" counter; the full list stays in the tooltip. */
export function listCell(items, { mono = false } = {}) {
  const list = (items || []).filter(Boolean);
  if (!list.length) return h('span', { class: 'text-muted' }, DASH);
  return h('span', { class: 'list-cell', title: list.join(', ') },
    h('span', { class: ['truncate', mono ? 'cell-mono' : ''] }, list[0]),
    list.length > 1 ? h('span', { class: 'list-more' }, `+${list.length - 1}`) : null);
}

export function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(Boolean).flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v === null || v === undefined || v === '' ? DASH : v)]));
}

export function codeBlock(code, { wrap = false, copy = true } = {}) {
  const pre = h('pre', { class: ['code-block', wrap ? 'wrap' : ''] }, code || '');
  if (!copy) return pre;
  const wrapEl = h('div', { class: 'code-wrap' });
  wrapEl.style.setProperty('position', 'relative');
  const btn = iconButton('copy', {
    title: t('Copy'),
    onClick: async () => {
      try { await copyText(code || ''); toast({ title: t('Copied to clipboard'), tone: 'success' }); } catch (e) { toast({ title: t('Copy failed'), tone: 'danger' }); }
    },
  });
  append(wrapEl, [pre, h('div', { class: 'code-actions' }, btn)]);
  return wrapEl;
}

export function stat(label, value, sub) {
  return h('div', { class: 'stat' }, h('span', { class: 'stat-label' }, label), h('span', { class: 'stat-value' }, value), sub ? h('span', { class: 'stat-sub' }, sub) : null);
}

/* ------------------------------------------------------------------ KPI */

export function deltaBadge(ratio, goodWhen = 'up') {
  if (!isNum(ratio)) return null;
  const up = ratio > 0.0005;
  const down = ratio < -0.0005;
  let tone = '';
  if (goodWhen && (up || down)) tone = (up === (goodWhen === 'up')) ? 'good' : 'bad';
  return h('span', { class: ['delta', tone], title: t('Change vs previous period') },
    up ? icon('arrow-up', { size: 11, strokeWidth: 2.5 }) : down ? icon('arrow-down', { size: 11, strokeWidth: 2.5 }) : null,
    fmt.pct(Math.abs(ratio)));
}

export function kpi({ label, value, unit, delta, goodWhen = 'up', meta, spark, sparkColor, tip, onClick, disabled, icon: iconName, tone }) {
  if (!iconName) [iconName, tone] = [kpiIconFor(label)[0], tone || kpiIconFor(label)[1]];
  const valueEl = h('span', { class: 'kpi-num' }, disabled ? t('Module disabled') : value);
  const clickable = Boolean(onClick && !disabled);
  // The label row keeps the full width (no wrapping next to a sparkline); the sparkline sits beside the figure.
  const el = h('div', { class: ['kpi', disabled ? 'disabled' : '', clickable ? 'clickable' : '', tone ? `tone-${tone}` : ''], tabindex: clickable ? 0 : null, role: clickable ? 'link' : null },
    h('div', { class: 'kpi-head' },
      h('div', { class: 'kpi-label' },
        iconName ? h('span', { class: 'kpi-ico', 'aria-hidden': 'true' }, icon(iconName, { size: 14 })) : null,
        h('span', { class: 'kpi-label-text', title: typeof label === 'string' ? label : null }, label),
        tip ? h('span', { class: 'info', 'data-tip': tip, tabindex: 0, 'aria-label': tip }, icon('info', { size: 13 })) : null)),
    h('div', { class: ['kpi-value-row', spark && !disabled ? 'has-spark' : ''] },
      h('div', { class: 'kpi-value', title: typeof value === 'string' ? value : null }, valueEl, unit && !disabled ? h('span', { class: 'unit' }, unit) : null),
      spark && !disabled ? sparkline(spark, sparkColor) : null),
    h('div', { class: 'kpi-meta' }, disabled ? null : deltaBadge(delta, goodWhen), disabled ? null : meta));
  if (!disabled && typeof value === 'string') countUpText(valueEl, value);
  if (clickable) {
    el.addEventListener('click', onClick);
    el.addEventListener('keydown', (e) => { if (e.key === 'Enter') onClick(); });
  }
  return el;
}

export function kpiSkeleton() {
  // Same three rows (label, figure, meta) and heights as a rendered KPI, so values land without a layout shift.
  return h('div', { class: ['kpi', 'kpi-skel'], 'aria-hidden': 'true' },
    h('div', { class: 'kpi-head' }, h('div', { class: ['skeleton', 'kpi-skel-label'] })),
    h('div', { class: 'kpi-value-row' }, h('div', { class: ['skeleton', 'kpi-skel-value'] })),
    h('div', { class: 'kpi-meta' }, h('div', { class: ['skeleton', 'kpi-skel-meta'] })));
}

/* ------------------------------------------------------------------ inputs */

export function segmented(options, value, onChange, { label } = {}) {
  const group = h('div', { class: 'segmented', role: 'group', 'aria-label': label || null });
  const render = (val) => {
    mount(group, options.map((o) => h('button', {
      type: 'button',
      'aria-pressed': o.value === val ? 'true' : 'false',
      onclick: () => { if (o.value !== val) { render(o.value); onChange(o.value); } },
      title: o.title || null,
    }, o.label)));
  };
  render(value);
  return group;
}

export function tabs(items, active, onChange) {
  const el = h('div', { class: 'tabs', role: 'tablist' });
  let current = active;
  const render = (cur, focusActive = false) => {
    current = cur;
    const btns = items.map((it) => {
      const selected = it.id === cur;
      const countClass = ['count', it.tone || ''];
      return h('button', {
        type: 'button',
        id: it.tabId || null,
        class: 'tab',
        role: 'tab',
        tabindex: selected ? 0 : -1,
        'aria-selected': selected ? 'true' : 'false',
        'aria-controls': it.controls || null,
        title: it.title || null,
        onclick: () => { if (it.id !== current) { render(it.id); onChange(it.id); } },
      }, it.label, isNum(it.count) ? h('span', { class: countClass }, fmt.int(it.count)) : null);
    });
    mount(el, btns);
    if (focusActive) {
      const activeBtn = btns.find((b) => b.getAttribute('aria-selected') === 'true');
      if (activeBtn) activeBtn.focus();
    }
  };
  el.addEventListener('keydown', (e) => {
    const idx = items.findIndex((it) => it.id === current);
    if (idx < 0) return;
    let next = idx;
    if (e.key === 'ArrowRight') next = (idx + 1) % items.length;
    else if (e.key === 'ArrowLeft') next = (idx - 1 + items.length) % items.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = items.length - 1;
    else return;
    e.preventDefault();
    if (next !== idx) {
      render(items[next].id, true);
      onChange(items[next].id);
    }
  });
  el.setActive = (id) => {
    if (items.some((it) => it.id === id) && id !== current) {
      render(id);
      onChange(id);
    }
  };
  /** Changes the number (and tone) of one tab in place, for a count that arrives after the page was drawn. */
  el.setCount = (id, count, tone = '') => {
    const item = items.find((it) => it.id === id);
    if (!item || (item.count === count && (item.tone || '') === tone)) return;
    Object.assign(item, { count, tone });
    render(current);
  };
  render(active);
  return el;
}

export function selectInput(options, value, onChange, attrs = {}) {
  const sel = h('select', { class: 'select', ...attrs, onchange: (e) => onChange && onChange(e.target.value) },
    options.map((o) => h('option', { value: o.value, selected: o.value === value ? true : null }, o.label)));
  return h('span', { class: 'select-wrap' }, sel, h('span', { class: 'chev', 'aria-hidden': 'true' }, icon('chevron-down', { size: 14 })));
}

/**
 * Branded dropdown listbox matching the app's top-bar control and popover look & feel across every browser
 * (including inside modal drawers). Supports flat `items` or titled `groups`, optional leading icon, secondary
 * option descriptions, status pills, keyboard navigation (ArrowUp/ArrowDown/Home/End/Escape), and live option updates.
 */
export function dropdownSelect({
  items = null,
  groups = null,
  value = '',
  onChange,
  iconName = null,
  ariaLabel = null,
  compact = false,
  align = 'end',
  disabled = false,
  cls = null,
} = {}) {
  let curValue = value;
  let curGroups = [];

  const normalize = (cfg) => {
    if (Array.isArray(cfg.groups) && cfg.groups.length) {
      return cfg.groups
        .filter((g) => g && Array.isArray(g.items) && g.items.length)
        .map((g) => ({ label: g.label || null, items: g.items.filter(Boolean) }));
    }
    const list = Array.isArray(cfg.items) ? cfg.items.filter(Boolean) : [];
    return list.length ? [{ label: null, items: list }] : [];
  };

  const allItems = () => curGroups.flatMap((g) => g.items);
  const findItem = (v) => allItems().find((it) => it.value === v) || allItems()[0] || null;

  const labelEl = h('span', { class: 'select-trigger-label' });
  const btn = h('button', {
    type: 'button',
    class: ['select-trigger', compact ? 'compact' : '', cls || ''],
    'aria-haspopup': 'listbox',
    'aria-expanded': 'false',
    'aria-label': ariaLabel || null,
    disabled: disabled || null,
  },
  iconName ? h('span', { class: 'select-trigger-icon', 'aria-hidden': 'true' }, icon(iconName, { size: compact ? 13 : 14 })) : null,
  labelEl,
  h('span', { class: 'chev', 'aria-hidden': 'true' }, icon('chevron-down', { size: compact ? 12 : 13 })));

  const syncLabel = () => {
    const active = findItem(curValue);
    if (active) curValue = active.value;
    const text = active ? (active.shortLabel || active.label) : DASH;
    labelEl.textContent = text;
    btn.title = active && active.desc ? `${active.label} \u00b7 ${active.desc}` : text;
  };

  curGroups = normalize({ items, groups });
  syncLabel();

  btn.addEventListener('click', () => {
    if (btn.disabled) return;
    const width = Math.max(btn.offsetWidth || 0, 220);
    openPopover(btn, (close) => {
      const listEl = h('div', { class: 'select-listbox', role: 'listbox', 'aria-label': ariaLabel || t('Options') });
      const optBtns = [];
      curGroups.forEach((group, gi) => {
        if (gi > 0) listEl.append(h('div', { class: 'menu-sep', role: 'separator' }));
        if (group.label) listEl.append(h('div', { class: 'menu-label', role: 'presentation' }, group.label));
        group.items.forEach((it) => {
          const selected = it.value === curValue;
          const optBtn = h('button', {
            type: 'button',
            class: ['select-opt', selected ? 'is-selected' : ''],
            role: 'option',
            'aria-selected': selected ? 'true' : 'false',
            tabindex: selected ? '0' : '-1',
            onclick: () => {
              const changed = it.value !== curValue;
              curValue = it.value;
              syncLabel();
              close();
              btn.focus();
              if (changed && onChange) onChange(curValue, it);
            },
          },
          h('span', { class: 'select-opt-main' },
            h('span', { class: 'select-opt-row' },
              h('span', { class: 'select-opt-label' }, it.label),
              it.tag ? h('span', { class: ['select-opt-tag', it.tagTone ? `tone-${it.tagTone}` : ''] }, it.tag) : null),
            it.desc ? h('span', { class: 'select-opt-desc' }, it.desc) : null),
          h('span', { class: 'select-opt-check', 'aria-hidden': 'true' }, selected ? icon('check', { size: 14 }) : null));
          optBtns.push(optBtn);
          listEl.append(optBtn);
        });
      });

      listEl.addEventListener('keydown', (e) => {
        if (!optBtns.length) return;
        const idx = optBtns.indexOf(document.activeElement);
        let next = -1;
        if (e.key === 'ArrowDown') next = idx < 0 ? 0 : (idx + 1) % optBtns.length;
        else if (e.key === 'ArrowUp') next = idx < 0 ? optBtns.length - 1 : (idx - 1 + optBtns.length) % optBtns.length;
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = optBtns.length - 1;
        else return;
        e.preventDefault();
        optBtns.forEach((b, i) => b.setAttribute('tabindex', i === next ? '0' : '-1'));
        optBtns[next].focus();
      });

      return listEl;
    }, { align, cls: 'select-popover', minWidth: width, role: 'presentation', focusSelected: true });
  });

  btn.getValue = () => curValue;
  btn.setValue = (nextVal) => {
    curValue = nextVal;
    syncLabel();
  };
  btn.setOptions = (nextCfg, nextVal = undefined) => {
    curGroups = normalize(nextCfg || {});
    if (nextVal !== undefined) curValue = nextVal;
    syncLabel();
  };
  return btn;
}

export function switchInput({ checked, onChange, disabled, label, id }) {
  const input = h('input', {
    type: 'checkbox', class: 'switch', role: 'switch', id: id || null,
    'aria-label': label || null, checked: Boolean(checked), disabled: disabled || null,
    onchange: (e) => onChange && onChange(e.target.checked, e.target),
  });
  input.setAttribute('aria-checked', checked ? 'true' : 'false');
  input.addEventListener('change', () => input.setAttribute('aria-checked', input.checked ? 'true' : 'false'));
  return input;
}

const LABELABLE = 'input:not([type="hidden"]), select, textarea, button, meter, output, progress';
let fieldSeq = 0;

/**
 * A captioned form field. A single input, select or textarea is wrapped in a <label>, so a click on the
 * caption focuses it. Anything else (preset buttons, radio or checkbox lists, a code block with a copy button)
 * gets a role="group" container: a <label> forwards clicks on its caption, help text and empty space to its
 * first labelable descendant, which would press the first preset button.
 */
export function field({ label, help, control, error }) {
  const targets = control instanceof Element ? [control, ...control.querySelectorAll(LABELABLE)].filter((el) => el.matches(LABELABLE)) : [];
  const single = targets.length === 1 && targets[0].tagName !== 'BUTTON';
  const id = single || !label ? null : `field-caption-${++fieldSeq}`;
  return h(single ? 'label' : 'div', { class: 'field', role: single ? null : 'group', 'aria-labelledby': id },
    label ? h('span', { class: 'field-label', id }, label) : null,
    control,
    help ? h('span', { class: 'field-help' }, help) : null,
    error ? h('span', { class: 'field-error' }, error) : null);
}

export function textInput({ value = '', placeholder, onInput, type = 'text', mono, attrs = {} }) {
  return h('input', { class: ['input', mono ? 'mono' : ''], type, value, placeholder: placeholder || null, oninput: onInput ? (e) => onInput(e.target.value) : null, ...attrs });
}

export function searchBox({ placeholder, onInput, value = '' }) {
  const input = h('input', { class: 'input', type: 'search', placeholder: placeholder || t('Search'), value, 'aria-label': placeholder || t('Search') });
  if (onInput) input.addEventListener('input', debounce(() => onInput(input.value), 160));
  return h('div', { class: 'search-input' }, h('span', { class: 'icon' }, icon('search', { size: 14 })), input);
}

/* ------------------------------------------------------------------ states */

const ERROR_COPY = {
  module_disabled: ['Module disabled', 'This module is turned off for this workspace. An administrator can enable it in Settings > Modules.', 'power'],
  not_configured: ['Workspace not configured', 'Connect a Google Cloud project and its data sources in Settings > Workspace to start collecting data.', 'database'],
  forbidden: ['Access restricted', 'Your role does not permit this view or action.', 'lock'],
  csrf_failed: ['Session expired', 'Reload the page to refresh your session and try again.', 'lock'],
  unauthenticated: ['Sign-in required', 'Your session is not authenticated. Reload the page to sign in again.', 'lock'],
  rate_limited: ['Too many requests', 'The request rate limit was reached. Wait a moment and try again.', 'clock'],
  upstream_error: ['Data source unavailable', 'A Google Cloud data source did not respond as expected.', 'alert-triangle'],
  network: ['Connection problem', 'The server could not be reached. Check your connection and retry.', 'globe'],
  not_found: ['Not found', 'The requested item no longer exists or is outside the selected period.', 'search'],
  bad_request: ['Invalid request', 'The server did not accept the request.', 'alert-circle'],
  conflict: ['Request conflict', 'The request conflicts with the current state.', 'alert-circle'],
};

/* Codes whose server message explains the cause to the user (shown under the generic copy; QA WS4-13). */
const SHOW_SERVER_DETAIL = new Set(['upstream_error', 'bad_request', 'conflict', 'not_found']);

export function emptyState({ icon: iconName = 'info', title, body, action, tone, compact }) {
  return h('div', { class: ['empty', tone || '', compact ? 'compact' : ''] },
    h('div', { class: 'empty-icon' }, icon(iconName, { size: 18 })),
    title ? h('div', { class: 'empty-title' }, title) : null,
    body ? h('div', { class: 'empty-body' }, body) : null,
    action || null);
}

export function errorState(err, { onRetry, compact } = {}) {
  const code = (err && err.code) || 'internal';
  const copy = ERROR_COPY[code] || ['Something went wrong', 'The request could not be completed.', 'alert-circle'];
  const detail = err && err.message && SHOW_SERVER_DETAIL.has(code) ? serverText(err.message) : null;
  const actions = [];
  if (code === 'module_disabled' || code === 'not_configured') {
    actions.push(button({ label: t('Open settings'), size: 'sm', onClick: () => { window.location.hash = code === 'module_disabled' ? '#/settings/modules' : '#/settings/workspace'; } }));
  }
  if (onRetry && !['module_disabled', 'not_configured', 'forbidden'].includes(code)) {
    actions.push(button({ label: t('Retry'), icon: 'refresh', size: 'sm', onClick: onRetry }));
  }
  return emptyState({
    icon: copy[2],
    tone: ['module_disabled', 'not_configured'].includes(code) ? 'warning' : 'error',
    title: t(copy[0]),
    body: detail ? `${t(copy[1])} ${detail}` : t(copy[1]),
    action: actions.length ? h('div', { class: 'row' }, actions) : null,
    compact,
  });
}

export function skeleton(kind = 'block', height) {
  if (kind === 'lines') {
    return h('div', null, [0, 1, 2, 3].map((i) => {
      const l = h('div', { class: ['skeleton', 'skeleton-line'] });
      l.style.setProperty('width', `${90 - i * 12}%`);
      return l;
    }));
  }
  if (kind === 'table') {
    return h('div', { class: 'card-body' }, [0, 1, 2, 3, 4, 5].map(() => h('div', { class: ['skeleton', 'skeleton-line'] })));
  }
  const el = h('div', { class: ['skeleton', 'skeleton-block'] });
  if (height) el.style.setProperty('height', `${height}px`);
  return el;
}

/** Render async content into a target with skeleton + structured error handling. */
export async function load(target, fetcher, render, { skeletonKind = 'block', height, signal } = {}) {
  if (signal && signal.aborted) return null;
  mount(target, skeleton(skeletonKind, height));
  try {
    const res = await fetcher();
    if (signal && signal.aborted) return null;
    mount(target);
    render(res);
    return res;
  } catch (err) {
    if (isAbort(err) || (signal && signal.aborted)) return null;
    mount(target, errorState(err, { onRetry: () => load(target, fetcher, render, { skeletonKind, height, signal }) }));
    return null;
  }
}

/** Friendly display label for internal meta.warnings source IDs (e.g. "caps_api:/v1/caps/projects"; QA WS4-08). */
function friendlyWarningSource(src) {
  const raw = String(src || '').trim();
  if (!raw) return null;
  if (raw.startsWith('caps_api:')) {
    const path = raw.slice('caps_api:'.length);
    if (path.startsWith('/v1/caps/projects')) return t('Caps API (project caps)');
    if (path.startsWith('/v1/caps/policy')) return t('Caps API (policy)');
    if (path.startsWith('/v1/caps/users')) return t('Caps API (user caps)');
    if (path.startsWith('/v1/groups')) return t('Caps API (groups)');
    if (path.startsWith('/v1/usage')) return t('Caps API (usage)');
    if (path.startsWith('/v1/wtu')) return t('Caps API (WTU)');
    return 'Caps API';
  }
  return raw;
}

/** Data source notices from meta.warnings. */
export function warningsNotice(warnings) {
  const seen = new Set();
  const list = (warnings || []).filter(Boolean).filter((w) => {
    const key = `${w.source || ''}|${w.code || ''}|${w.message || ''}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  if (!list.length) return null;
  const LIMIT = 5;
  const item = (w) => {
    const text = noticeText(w);
    const original = w.message && w.message !== text ? w.message : null;
    const srcLabel = friendlyWarningSource(w.source);
    return h('li', original ? { title: original } : null,
      srcLabel ? h('span', { class: 'fw-600', title: w.source || '' }, srcLabel) : null,
      srcLabel ? ' \u2014 ' : null, text);
  };
  const body = h('div', { class: 'banner-body' },
    h('div', { class: 'banner-title' }, t('{n} data source notices', { n: list.length })),
    h('ul', { class: 'notice-list' }, list.slice(0, LIMIT).map(item)),
    list.length > LIMIT ? h('details', { class: 'notice-more' },
      h('summary', null, t('Show {n} more', { n: list.length - LIMIT })),
      h('ul', { class: 'notice-list' }, list.slice(LIMIT).map(item))) : null);
  return h('div', { class: ['banner', 'banner-warning'], role: 'status' }, h('span', { class: 'banner-icon' }, icon('alert-triangle', { size: 16 })), body);
}

export function banner({ tone = 'info', title, text, actions, iconName }) {
  const icons = { info: 'info', warning: 'alert-triangle', danger: 'alert-circle', success: 'check-circle', neutral: 'info' };
  return h('div', { class: ['banner', `banner-${tone}`], role: 'status' },
    h('span', { class: 'banner-icon' }, icon(iconName || icons[tone] || 'info', { size: 16 })),
    h('div', { class: 'banner-body' }, title ? h('div', { class: 'banner-title' }, title) : null, text ? h('div', { class: 'banner-text' }, text) : null),
    actions ? h('div', { class: 'banner-actions' }, actions) : null);
}

/* ------------------------------------------------------------------ data table */

export function dataTable(opts) {
  const {
    pageSize = 10, searchable = true, searchKeys = null, exportName = null,
    toolbar = null, onRowClick = null, initialSort = null, maxHeight = null, title = null,
  } = opts;
  // Columns with exportOnly are in the CSV file but not on the page.
  const columns = opts.columns.filter((c) => !c.exportOnly);
  // rows === null means the backing source could not be read (distinct from an empty result).
  let unavailable = opts.rows === null;
  const rows = Array.isArray(opts.rows) ? opts.rows : [];
  const resolveEmptyText = () => (unavailable
    ? (opts.unavailableText || t('Data source unavailable. See the data source notices above.'))
    : (opts.emptyText || null));
  let emptyText = resolveEmptyText();
  const state = { q: '', sortKey: initialSort ? initialSort.key : null, sortDir: initialSort ? initialSort.dir : 'desc', page: 0 };
  const root = h('div', { class: 'data-table' });
  const tbody = h('tbody');
  const thead = h('thead');
  const pager = h('div', { class: 'table-pager' });
  const wrap = h('div', { class: 'table-wrap' }, h('table', { class: 'table' }, thead, tbody));
  if (maxHeight) wrap.style.setProperty('--table-max-h', `${maxHeight}px`);
  // Paginated tables show the whole page (no second, nested scrollbar that cuts a row in half).
  else if (pageSize && pageSize <= 25) wrap.classList.add('auto-h');
  // Wide tables scroll inside the card; an edge fade shows there is more to the right or left.
  const syncEdges = () => {
    const max = wrap.scrollWidth - wrap.clientWidth;
    root.classList.toggle('can-scroll-right', max > 2 && wrap.scrollLeft < max - 2);
    root.classList.toggle('can-scroll-left', max > 2 && wrap.scrollLeft > 2);
    root.classList.toggle('is-wide', max > 2);
    // Sideways scrolling snaps to column starts right after the pinned identity column, so no cell is left half
    // hidden behind it.
    const first = wrap.querySelector('thead th');
    if (max > 2 && first) wrap.style.setProperty('scroll-padding-left', `${first.offsetWidth}px`);
    else wrap.style.removeProperty('scroll-padding-left');
  };
  wrap.addEventListener('scroll', syncEdges, { passive: true });
  if (typeof ResizeObserver === 'function') new ResizeObserver(syncEdges).observe(wrap);

  const valueOf = (row, col) => (col.value ? col.value(row) : row[col.key]);
  const textOf = (row) => {
    const keys = searchKeys || columns.map((c) => c.key);
    return keys.map((k) => {
      const col = columns.find((c) => c.key === k);
      const v = col && col.value ? col.value(row) : row[k];
      return v === null || v === undefined ? '' : (typeof v === 'object' ? JSON.stringify(v) : String(v));
    }).join(' ').toLowerCase();
  };

  const filtered = () => {
    let list = rows;
    if (state.q) {
      const q = state.q.toLowerCase();
      list = list.filter((r) => textOf(r).includes(q));
    }
    if (state.sortKey) {
      const col = columns.find((c) => c.key === state.sortKey);
      if (col) {
        const dir = state.sortDir === 'asc' ? 1 : -1;
        list = list.slice().sort((a, b) => {
          const va = valueOf(a, col);
          const vb = valueOf(b, col);
          if (va === vb) return 0;
          if (va === null || va === undefined || va === '') return 1;
          if (vb === null || vb === undefined || vb === '') return -1;
          if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * dir;
          return String(va).localeCompare(String(vb)) * dir;
        });
      }
    }
    return list;
  };

  const renderHead = () => {
    mount(thead, h('tr', null, columns.map((col) => {
      const sortable = col.sortable !== false && !col.actions;
      const sorted = state.sortKey === col.key;
      const th = h('th', {
        class: [col.align || '', sortable ? 'sortable' : ''],
        scope: 'col',
        title: col.title || null,
        'aria-sort': sorted ? (state.sortDir === 'asc' ? 'ascending' : 'descending') : null,
      }, col.label, sortable ? h('span', { class: 'sort-ind' }, icon(sorted ? (state.sortDir === 'asc' ? 'chevron-up' : 'chevron-down') : 'chevrons-up-down', { size: 12 })) : null);
      if (col.width) th.style.setProperty('width', col.width);
      if (sortable) {
        th.tabIndex = 0;
        const toggle = () => {
          if (state.sortKey === col.key) state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
          else { state.sortKey = col.key; state.sortDir = col.align === 'num' ? 'desc' : 'asc'; }
          state.page = 0;
          renderHead();
          renderBody();
        };
        th.addEventListener('click', toggle);
        th.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
      }
      return th;
    })));
  };

  const renderBody = () => {
    const list = filtered();
    const pages = Math.max(1, Math.ceil(list.length / pageSize));
    state.page = Math.min(state.page, pages - 1);
    const slice = pageSize ? list.slice(state.page * pageSize, state.page * pageSize + pageSize) : list;
    if (!slice.length) {
      mount(tbody, h('tr', null, h('td', { colspan: columns.length, class: 'table-empty' }, state.q ? t('No results match your search.') : (emptyText || t('No records in this period.')))));
    } else {
      mount(tbody, slice.map((row) => {
        const tr = h('tr', { class: onRowClick ? 'row-click' : null }, columns.map((col) => {
          let content;
          if (col.render) content = col.render(row);
          else {
            const v = row[col.key];
            content = v === null || v === undefined || v === '' ? DASH : (col.format ? col.format(v, row) : String(v));
          }
          return h('td', { class: [col.align || '', col.wrap ? 'wrap' : ''] }, content);
        }));
        if (onRowClick) {
          tr.tabIndex = 0;
          tr.addEventListener('click', (e) => { if (!e.target.closest('button, a, input, select, summary, details')) onRowClick(row); });
          tr.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target === tr) onRowClick(row); });
        }
        return tr;
      }));
    }
    if (pageSize && list.length > pageSize) {
      mount(pager,
        h('span', null, t('{from}-{to} of {total}', { from: fmt.int(state.page * pageSize + 1), to: fmt.int(Math.min(list.length, (state.page + 1) * pageSize)), total: fmt.int(list.length) })),
        h('div', { class: 'pager-btns' },
          button({ icon: 'chevron-left', size: 'sm', title: t('Previous page'), disabled: state.page === 0, onClick: () => { state.page -= 1; renderBody(); } }),
          button({ icon: 'chevron-right', size: 'sm', title: t('Next page'), disabled: state.page >= pages - 1, onClick: () => { state.page += 1; renderBody(); } })));
      pager.hidden = false;
    } else {
      pager.hidden = true;
      if (list.length) mount(pager, h('span', null, t('{total} records', { total: fmt.int(list.length) })));
    }
  };

  const toolbarLeft = h('div', { class: 'left' });
  const toolbarRight = h('div', { class: 'right' });
  if (title) append(toolbarLeft, [h('span', { class: 'fw-600' }, title)]);
  if (searchable) {
    append(toolbarLeft, [searchBox({ onInput: (q) => { state.q = q; state.page = 0; renderBody(); } })]);
  }
  if (toolbar) append(toolbarLeft, [toolbar]);
  if (exportName) {
    append(toolbarRight, [button({
      label: t('Export CSV'), icon: 'download', size: 'sm',
      onClick: () => downloadText(`${exportName}.csv`, toCsv(opts.columns.filter((c) => !c.actions && c.csv !== false), filtered())),
    })]);
  }
  if (searchable || toolbar || exportName || title) {
    append(root, [h('div', { class: 'table-toolbar' }, toolbarLeft, toolbarRight)]);
  }
  append(root, [wrap, pager]);
  renderHead();
  renderBody();
  root.setRows = (newRows) => {
    opts.rows = newRows;
    unavailable = newRows === null;
    emptyText = resolveEmptyText();
    rows.length = 0;
    if (Array.isArray(newRows)) rows.push(...newRows);
    state.page = 0;
    renderBody();
    syncEdges();
  };
  return root;
}

/**
 * Page-level sticky table headers: each auto-height table's header follows the top bar while its rows scroll by
 * (the table wrapper scrolls sideways, so CSS sticky alone cannot pin it to the page).
 */
let stickyWindowBound = false;
let stickyWindowHook = null;

export function initStickyTableHeads(scroller, getTop) {
  let raf = 0;
  const update = () => {
    raf = 0;
    const top = getTop();
    document.querySelectorAll('.table-wrap.auto-h').forEach((wrap) => {
      const thead = wrap.querySelector('thead');
      if (!thead) return;
      const r = wrap.getBoundingClientRect();
      const off = Math.round(Math.max(0, Math.min(top - r.top, r.height - thead.offsetHeight - 48)));
      const next = off > 0 ? `translateY(${off}px)` : '';
      if (thead.style.transform === next) return;
      if (next) thead.style.setProperty('transform', next); else thead.style.removeProperty('transform');
      thead.classList.toggle('is-stuck', off > 0);
    });
  };
  const schedule = () => { if (!raf) raf = requestAnimationFrame(update); };
  if (scroller) scroller.addEventListener('scroll', schedule, { passive: true });
  stickyWindowHook = schedule;
  if (!stickyWindowBound) {
    stickyWindowBound = true;
    const onWin = () => { if (stickyWindowHook) stickyWindowHook(); };
    window.addEventListener('scroll', onWin, { passive: true });
    window.addEventListener('resize', onWin);
  }
  return schedule;
}

/* ------------------------------------------------------------------ overlays */

/**
 * Exit motion for dialogs (modal 160 ms, drawer 180 ms): close() plays the leave animation first, then closes.
 * Esc and light dismiss go through the same path; reduced motion closes at once.
 */
export function withExitMotion(dialog, ms = 160) {
  const nativeClose = HTMLDialogElement.prototype.close.bind(dialog);
  dialog.close = (value) => {
    if (REDUCED_MOTION || !dialog.open || dialog.classList.contains('is-closing')) { nativeClose(value); return; }
    dialog.classList.add('is-closing');
    setTimeout(() => nativeClose(value), ms);
  };
  dialog.addEventListener('cancel', (e) => {
    if (REDUCED_MOTION || dialog.classList.contains('is-closing')) return;
    e.preventDefault();
    dialog.close();
  });
  return dialog;
}

function attachLightDismiss(dialog) {
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    dialog.addEventListener('click', (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside = rect.top <= event.clientY && event.clientY <= rect.top + rect.height
        && rect.left <= event.clientX && event.clientX <= rect.left + rect.width;
      if (!inside) dialog.close();
    });
  }
}

export function openDrawer({ title, subtitle, lead, width, content, actions }) {
  const body = h('div', { class: 'drawer-body' });
  const dialog = h('dialog', { class: 'drawer', closedby: 'any', 'aria-label': typeof title === 'string' ? title : t('Details') },
    h('div', { class: 'drawer-header' },
      h('div', { class: 'drawer-heading' }, lead || null,
        h('div', { class: 'cell-stack' }, h('div', { class: 'drawer-title' }, title), subtitle ? h('div', { class: 'drawer-subtitle' }, subtitle) : null)),
      h('div', { class: 'row' }, actions || null, iconButton('x', { title: t('Close'), onClick: () => dialog.close() }))),
    body);
  if (width) dialog.style.setProperty('--drawer-w', `${width}px`);
  withExitMotion(dialog, 180);
  attachLightDismiss(dialog);
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  if (typeof content === 'function') content(body, dialog);
  else if (content) append(body, [content]);
  dialog.showModal();
  return { dialog, body, close: () => dialog.close() };
}

export function openModal({ title, subtitle, body, footer, wide, onClose, dismissible = true }) {
  const bodyEl = h('div', { class: 'modal-body' });
  const footerEl = h('div', { class: 'modal-footer' });
  const dialog = h('dialog', { class: ['modal', wide ? 'wide' : ''], closedby: dismissible ? 'any' : 'closerequest', 'aria-label': title },
    h('div', { class: 'modal-header' },
      h('div', null, h('h2', { class: 'modal-title' }, title), subtitle ? h('p', { class: 'modal-subtitle' }, subtitle) : null),
      iconButton('x', { title: t('Close'), onClick: () => dialog.close() })),
    bodyEl, footerEl);
  withExitMotion(dialog, 160);
  if (dismissible) attachLightDismiss(dialog);
  dialog.addEventListener('close', () => { dialog.remove(); if (onClose) onClose(dialog.returnValue); });
  document.body.append(dialog);
  if (typeof body === 'function') body(bodyEl, dialog); else if (body) append(bodyEl, [body]);
  if (typeof footer === 'function') footer(footerEl, dialog); else if (footer) append(footerEl, [footer]); else footerEl.remove();
  dialog.showModal();
  return { dialog, body: bodyEl, footer: footerEl, close: (v) => dialog.close(v) };
}

/** Promise-based confirmation. requireText forces typing an exact phrase for destructive actions. */
export function confirmDialog({ title, message, details, confirmLabel, tone = 'primary', requireText = null }) {
  return new Promise((resolve) => {
    let resolved = false;
    const finish = (v) => { if (!resolved) { resolved = true; resolve(v); } };
    const confirmBtn = button({ label: confirmLabel || t('Confirm'), variant: tone === 'danger' ? 'danger' : 'primary', disabled: Boolean(requireText) });
    const cancelBtn = button({ label: t('Cancel') });
    const m = openModal({
      title,
      body: (el) => {
        append(el, [message ? h('p', { class: 'muted' }, message) : null, details || null]);
        if (requireText) {
          const input = textInput({ placeholder: requireText, attrs: { 'aria-label': t('Confirmation text'), autocomplete: 'off' } });
          input.addEventListener('input', () => { confirmBtn.disabled = input.value.trim() !== requireText; });
          append(el, [field({ label: t('Type {text} to confirm', { text: requireText }), control: input })]);
          setTimeout(() => input.focus(), 30);
        }
      },
      footer: (el) => append(el, [cancelBtn, confirmBtn]),
      onClose: () => finish(false),
    });
    cancelBtn.addEventListener('click', () => { finish(false); m.close(); });
    confirmBtn.addEventListener('click', () => { finish(true); m.close(); });
  });
}

/**
 * Modal alert displayed when a Read-Only Viewer attempts to change settings or run a control action.
 */
export function alertPermissionRequired({ action, iamPermission, reason } = {}) {
  if (document.querySelector('dialog.perm-alert-modal')) return null;
  const s = session();
  const email = s.email || t('Viewer');
  const m = openModal({
    title: t('Permission required'),
    subtitle: t('Read-only account (Viewer)'),
    body: (el, dialog) => {
      dialog.classList.add('perm-alert-modal');
      append(el, [
        banner({
          tone: 'warning',
          iconName: 'lock',
          title: t('Administrator permissions required'),
          text: t('Your account has Read-Only (Viewer) access. You can view the dashboards and analytics, but modifying settings or running controls requires Administrator permissions.'),
        }),
        kv([
          action ? [t('Requested action'), action] : null,
          [t('Current account'), h('span', { class: 'mono' }, email)],
          [t('Current role'), badge(t('Viewer (Read-only)'), 'neutral', { size: 'sm' })],
          [t('Required role'), badge(t('Administrator'), 'accent', { size: 'sm' })],
          iamPermission ? [t('Required Google Cloud IAM'), h('code', { class: 'cell-mono' }, iamPermission)] : null,
          reason ? [t('Details'), serverText(reason)] : null,
        ]),
        h('p', { class: 'muted' }, t('To control or change this setting, ask a workspace administrator to grant Administrator permissions to your account in Settings > Access control (or grant the required Google Cloud IAM permissions).')),
      ]);
    },
    footer: (el, dialog) => append(el, [
      button({ label: t('OK'), variant: 'primary', onClick: () => dialog.close() }),
    ]),
  });
  return m;
}

export function requireAdmin(action, iamPermission) {
  if (isAdmin()) return true;
  alertPermissionRequired({ action, iamPermission });
  return false;
}

let activePopover = null;
let lastClosed = { anchor: null, at: 0 };

export function closePopover() {
  if (activePopover) activePopover();
}

/** Anchored popover menu using the Popover API when available, with a manual fallback. */
export function openPopover(anchor, build, { align = 'end', wide = false, cls = null, minWidth = 0, role = 'dialog', focusSelected = false } = {}) {
  if (lastClosed.anchor === anchor && Date.now() - lastClosed.at < 250) return null;
  closePopover();
  const pop = h('div', { class: ['popover', wide ? 'wide' : '', cls || ''], role: role || null });
  if (minWidth > 0) pop.style.setProperty('min-width', `${Math.round(minWidth)}px`);
  const native = typeof pop.showPopover === 'function';
  let closed = false;
  const cleanup = () => {
    if (closed) return;
    closed = true;
    lastClosed = { anchor, at: Date.now() };
    document.removeEventListener('mousedown', outside, true);
    document.removeEventListener('keydown', onKey, true);
    window.removeEventListener('resize', close);
    window.removeEventListener('scroll', reposition, true);
    anchor.setAttribute('aria-expanded', 'false');
    pop.remove();
    if (activePopover === close) activePopover = null;
  };
  const close = () => {
    if (native && pop.matches(':popover-open')) { try { pop.hidePopover(); } catch (e) { /* already closed */ } }
    cleanup();
  };
  const outside = (e) => { if (!pop.contains(e.target) && !anchor.contains(e.target)) close(); };
  const onKey = (e) => { if (e.key === 'Escape') { close(); anchor.focus(); } };
  const reposition = () => {
    const r = anchor.getBoundingClientRect();
    const pw = pop.offsetWidth;
    const ph = pop.offsetHeight;
    let left = align === 'start' ? r.left : r.right - pw;
    left = Math.max(8, Math.min(left, window.innerWidth - pw - 8));
    let top = r.bottom + 6;
    if (top + ph > window.innerHeight - 8) {
      if (r.top - ph - 6 >= 8) top = r.top - ph - 6;
      else top = Math.max(8, window.innerHeight - ph - 8);
    }
    pop.style.setProperty('left', `${left}px`);
    pop.style.setProperty('top', `${top}px`);
  };
  const host = anchor.closest('dialog') || document.body;
  host.append(pop);
  append(pop, [build(close)]);
  if (native) {
    pop.setAttribute('popover', 'manual');
    pop.showPopover();
  } else {
    pop.classList.add('is-open');
  }
  document.addEventListener('mousedown', outside, true);
  document.addEventListener('keydown', onKey, true);
  window.addEventListener('resize', close);
  window.addEventListener('scroll', reposition, true);
  anchor.setAttribute('aria-expanded', 'true');
  reposition();
  activePopover = close;
  const target = (focusSelected && pop.querySelector('[aria-selected="true"]'))
    || pop.querySelector('button, input, select, [tabindex="0"]');
  if (target) setTimeout(() => { target.focus(); if (focusSelected) target.scrollIntoView({ block: 'nearest' }); }, 0);
  return close;
}

export function menuItem({ label, desc, iconName, checked, onClick, danger }) {
  return h('button', { type: 'button', class: ['menu-item', danger ? 'danger' : ''], onclick: onClick, role: 'menuitem' },
    iconName ? h('span', { class: 'menu-icon' }, icon(iconName, { size: 15 })) : null,
    h('span', null, label, desc ? h('span', { class: 'menu-desc' }, desc) : null),
    checked ? h('span', { class: 'menu-check' }, icon('check', { size: 14 })) : null);
}

/* ------------------------------------------------------------------ date range picker */

/**
 * Unified date range popover: compact 1-click quick preset chips (7d/14d/30d/90d/MTD/Prev month),
 * immediately visible custom start/end <input type="date"> controls with live day count and Apply,
 * plus accumulated calendar month chips.
 */
export function openDateRangePopover(anchor, {
  start,
  end,
  preset = '14d',
  scope = 'all',
  extraPresets = null,
  align = 'end',
  onSelect,
} = {}) {
  const maxDate = today();
  const curStart = start || computeRange('14d').start;
  const curEnd = end || maxDate;

  return openPopover(anchor, (close) => {
    const startIn = h('input', {
      class: 'input',
      type: 'date',
      value: curStart,
      max: curEnd && curEnd <= maxDate ? curEnd : maxDate,
      'aria-label': t('Start date'),
    });
    const endIn = h('input', {
      class: 'input',
      type: 'date',
      value: curEnd,
      min: curStart || null,
      max: maxDate,
      'aria-label': t('End date'),
    });
    const err = h('div', { class: 'field-error', role: 'alert' });
    const spanBadge = h('span', { class: 'cell-sub tabular' });

    const syncSpan = () => {
      err.textContent = '';
      const s = startIn.value;
      const e = endIn.value;
      if (s) endIn.min = s;
      else endIn.removeAttribute('min');
      startIn.max = e && e <= maxDate ? e : maxDate;
      if (parseDate(s) && parseDate(e) && s <= e) {
        const days = diffDays(s, e) + 1;
        spanBadge.textContent = t('{n} days', { n: fmt.int(days) });
      } else {
        spanBadge.textContent = '';
      }
    };
    syncSpan();

    const apply = () => {
      const s = startIn.value;
      const e = endIn.value;
      if (!parseDate(s) || !parseDate(e) || s > e) {
        err.textContent = t('Choose a valid start and end date.');
        return;
      }
      const span = (parseDate(e) - parseDate(s)) / 86400000;
      if (span > MAX_RANGE_DAYS - 1) {
        err.textContent = t('The maximum range is 400 days.');
        return;
      }
      close();
      if (onSelect) onSelect({ preset: 'custom', start: s, end: e });
    };

    [startIn, endIn].forEach((inp) => {
      inp.addEventListener('input', syncSpan);
      inp.addEventListener('change', syncSpan);
      inp.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          apply();
        }
      });
    });

    const presetChips = [];
    if (Array.isArray(extraPresets)) {
      extraPresets.filter(Boolean).forEach((ep) => {
        const active = preset === ep.key;
        const epChip = chip(ep.label, {
          pressed: active,
          title: ep.start && ep.end ? fmt.dateRange(ep.start, ep.end) : ep.label,
          onClick: () => {
            close();
            if (onSelect) onSelect({ preset: ep.key, start: ep.start, end: ep.end });
          },
        });
        epChip.style.setProperty('flex', '1 0 100%');
        epChip.style.setProperty('max-width', 'none');
        presetChips.push(epChip);
      });
    }
    PRESETS.forEach((p) => {
      const r = computeRange(p);
      if (!r) return;
      presetChips.push(chip(t(PRESET_LABELS[p]), {
        pressed: preset === p,
        title: fmt.dateRange(r.start, r.end),
        onClick: () => {
          close();
          if (onSelect) onSelect({ preset: p, start: r.start, end: r.end });
        },
      }));
    });

    const months = availableMonthsFor(scope);
    const curYm = String(maxDate || '').slice(0, 7);
    const prevRng = computeRange('prev_month');
    const prevYm = prevRng && prevRng.start ? prevRng.start.slice(0, 7) : '';
    const selectMonth = (ym) => {
      close();
      if (ym === curYm) {
        const r = computeRange('mtd');
        if (onSelect && r) onSelect({ preset: 'mtd', start: r.start, end: r.end });
        return;
      }
      if (ym === prevYm) {
        const r = computeRange('prev_month');
        if (onSelect && r) onSelect({ preset: 'prev_month', start: r.start, end: r.end });
        return;
      }
      const mr = monthRange(ym);
      if (mr && onSelect) onSelect({ preset: 'custom', start: mr.start, end: mr.end });
    };

    const startField = h('label', { class: 'field' },
      h('span', { class: 'field-label' }, t('Start date')),
      startIn);
    const endField = h('label', { class: 'field' },
      h('span', { class: 'field-label' }, t('End date')),
      endIn);

    const body = h('div', { class: 'popover-body' },
      h('div', { class: 'stack-sm' },
        h('div', { class: 'menu-label' }, t('Quick ranges')),
        h('div', { class: 'month-grid' }, presetChips)),
      h('div', { class: 'menu-sep' }),
      h('div', { class: 'stack-sm' },
        h('div', { class: 'row between' },
          h('div', { class: 'menu-label' }, t('Custom range')),
          spanBadge),
        h('div', { class: 'date-inputs' }, startField, endField),
        err,
        button({ label: t('Apply range'), icon: 'check', variant: 'primary', size: 'sm', cls: 'btn-block', onClick: apply })),
      months.length ? h('div', { class: 'menu-sep' }) : null,
      months.length ? h('div', { class: 'stack-sm' },
        h('div', { class: 'menu-label' }, t('By month')),
        h('div', { class: 'month-grid' }, months.map((ym) => {
          const mr = monthRange(ym);
          const pressed = Boolean(mr && curStart === mr.start && curEnd === mr.end && preset !== 'cap');
          let label = ym;
          try {
            label = new Intl.DateTimeFormat(getLocale() === 'ko' ? 'ko-KR' : 'en-US', { year: 'numeric', month: 'short', timeZone: 'UTC' }).format(new Date(`${ym}-01T00:00:00Z`));
          } catch (e) { label = ym; }
          return chip(label, { pressed, title: mr ? fmt.dateRange(mr.start, mr.end) : ym, onClick: () => selectMonth(ym) });
        }))) : null);
    body.style.setProperty('max-height', 'min(82vh, 560px)');
    body.style.setProperty('overflow-y', 'auto');
    return body;
  }, { wide: true, align });
}

/**
 * Trigger button for the unified date range popover. Always renders the active date span
 * alongside any preset label so the active reporting window is never ambiguous.
 */
export function dateRangeControl({
  getState,
  scope = 'all',
  extraPresets = null,
  onSelect,
  compact = false,
  align = 'end',
  cls = null,
} = {}) {
  const btn = h('button', {
    type: 'button',
    class: ['control', compact ? 'compact' : '', cls || ''],
    'aria-haspopup': 'dialog',
    'aria-expanded': 'false',
    'aria-label': t('Period'),
  });

  const resolve = () => {
    const st = (typeof getState === 'function' ? getState() : null) || {};
    return {
      preset: st.preset || '14d',
      start: st.start || store.range.start,
      end: st.end || store.range.end,
      extraPresets: typeof extraPresets === 'function' ? extraPresets() : extraPresets,
    };
  };

  const sync = () => {
    const st = resolve();
    const spanText = fmt.dateRange(st.start, st.end);
    const extras = Array.isArray(st.extraPresets) ? st.extraPresets : [];
    const extraMatch = extras.find((e) => e && e.key === st.preset);
    const isCustom = !extraMatch && (!st.preset || st.preset === 'custom' || !PRESET_LABELS[st.preset]);
    const primaryLabel = extraMatch
      ? extraMatch.label
      : (isCustom ? spanText : t(PRESET_LABELS[st.preset]));

    btn.title = `${primaryLabel} \u00b7 ${spanText}`;
    if (isCustom) btn.style.setProperty('border-color', 'var(--accent)');
    else btn.style.removeProperty('border-color');

    if (compact) {
      mount(btn,
        icon('calendar', { size: 13 }),
        h('span', { class: isCustom ? 'fw-600 tabular' : '' }, primaryLabel),
        h('span', { class: 'chev', 'aria-hidden': 'true' }, icon('chevron-down', { size: 12 })));
    } else if (isCustom) {
      mount(btn,
        icon('calendar', { size: 14 }),
        h('span', { class: 'fw-600 tabular' }, spanText),
        h('span', { class: ['control-label', 'hide-mobile'] }, t('Custom range')),
        h('span', { class: 'chev', 'aria-hidden': 'true' }, icon('chevron-down', { size: 13 })));
    } else {
      mount(btn,
        icon('calendar', { size: 14 }),
        h('span', null, primaryLabel),
        h('span', { class: ['control-label', 'tabular', 'hide-mobile'] }, spanText),
        h('span', { class: 'chev', 'aria-hidden': 'true' }, icon('chevron-down', { size: 13 })));
    }
  };

  btn.addEventListener('click', () => {
    const st = resolve();
    openDateRangePopover(btn, {
      start: st.start,
      end: st.end,
      preset: st.preset,
      scope: typeof scope === 'function' ? scope() : scope,
      extraPresets: st.extraPresets,
      align,
      onSelect: (next) => {
        if (onSelect) onSelect(next);
        sync();
      },
    });
  });

  sync();
  btn.sync = sync;
  return btn;
}

/* ------------------------------------------------------------------ toasts */

let toastRegion = null;

export function toast({ title, text, tone = 'info', timeout = 4800, action = null }) {
  if (!toastRegion) {
    toastRegion = h('div', { class: 'toast-region', 'aria-live': 'polite' });
    document.body.append(toastRegion);
    if (typeof toastRegion.showPopover === 'function') toastRegion.setAttribute('popover', 'manual');
  }
  if (typeof toastRegion.showPopover === 'function') {
    try { if (toastRegion.matches(':popover-open')) toastRegion.hidePopover(); toastRegion.showPopover(); } catch (e) { /* ignore */ }
  }
  const icons = { success: 'check-circle', danger: 'alert-circle', warning: 'alert-triangle', info: 'info' };
  const el = h('div', { class: ['toast', `toast-${tone}`], role: tone === 'danger' ? 'alert' : 'status' },
    h('span', { class: 'toast-icon' }, icon(icons[tone] || 'info', { size: 16 })),
    h('div', { class: 'toast-body' }, h('div', { class: 'toast-title' }, title), text ? h('div', { class: 'toast-text' }, text) : null,
      action && action.label ? h('button', { type: 'button', class: 'toast-action', onclick: () => { dismiss(); if (action.onClick) action.onClick(); } }, action.label) : null),
    iconButton('x', { title: t('Dismiss'), size: 14, onClick: () => dismiss() }));
  // Exit animation, pause while hovered, and at most three toasts on screen (oldest leaves first).
  let left = timeout;
  let started = Date.now();
  let timer = 0;
  function dismiss() {
    clearTimeout(timer);
    if (el.classList.contains('is-leaving')) return;
    el.classList.add('is-leaving');
    setTimeout(() => el.remove(), 180);
  }
  const arm = () => { started = Date.now(); timer = setTimeout(dismiss, left); };
  el.addEventListener('mouseenter', () => { clearTimeout(timer); left = Math.max(1200, left - (Date.now() - started)); });
  el.addEventListener('mouseleave', arm);
  toastRegion.append(el);
  const live = [...toastRegion.querySelectorAll('.toast:not(.is-leaving)')];
  live.slice(0, Math.max(0, live.length - 3)).forEach((x) => x.dispatchEvent(new CustomEvent('toast-dismiss')));
  el.addEventListener('toast-dismiss', dismiss);
  arm();
  return dismiss;
}

/* ------------------------------------------------------------------ tooltips */

let tipEl = null;
export function initTooltips() {
  const show = (target) => {
    const text = target.getAttribute('data-tip');
    if (!text) return;
    if (!tipEl) tipEl = h('div', { class: 'tooltip', role: 'tooltip' });
    const host = target.closest('dialog') || document.body;
    if (tipEl.parentNode !== host) host.append(tipEl);
    tipEl.textContent = text;
    tipEl.classList.add('show');
    const r = target.getBoundingClientRect();
    const tw = tipEl.offsetWidth;
    const th = tipEl.offsetHeight;
    let left = r.left + r.width / 2 - tw / 2;
    left = Math.max(8, Math.min(left, window.innerWidth - tw - 8));
    let top = r.top - th - 8;
    if (top < 8) top = r.bottom + 8;
    tipEl.style.setProperty('left', `${left}px`);
    tipEl.style.setProperty('top', `${top}px`);
  };
  // Hover opens after a short delay (no flicker while the pointer crosses icons); moving between tips while one is
  // open switches instantly. Keyboard focus opens at once. Escape closes.
  let timer = 0;
  let lastHide = 0;
  const hide = () => { clearTimeout(timer); if (tipEl && tipEl.classList.contains('show')) { tipEl.classList.remove('show'); lastHide = Date.now(); } };
  document.addEventListener('mouseover', (e) => {
    const tg = e.target.closest && e.target.closest('[data-tip]');
    if (!tg) return;
    clearTimeout(timer);
    const warm = (tipEl && tipEl.classList.contains('show')) || Date.now() - lastHide < 400;
    if (warm) show(tg); else timer = setTimeout(() => show(tg), 350);
  });
  document.addEventListener('mouseout', (e) => { const tg = e.target.closest && e.target.closest('[data-tip]'); if (tg) hide(); });
  document.addEventListener('focusin', (e) => { const tg = e.target.closest && e.target.closest('[data-tip]'); if (tg) show(tg); });
  document.addEventListener('focusout', hide);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hide(); });
  window.addEventListener('scroll', hide, true);
}

/* ------------------------------------------------------------------ markdown-lite */

function inline(text) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const tok = m[0];
    if (tok.startsWith('**')) out.push(h('strong', null, tok.slice(2, -2)));
    else out.push(h('code', null, tok.slice(1, -1)));
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

/** Render a small, safe markdown subset (paragraphs, bullets, numbered lists, headings, bold, code). */
export function markdownLite(text) {
  const root = h('div', { class: 'md' });
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  let para = [];
  let list = null;
  const flushPara = () => { if (para.length) { root.append(h('p', null, inline(para.join(' ')))); para = []; } };
  const flushList = () => { if (list) { root.append(list); list = null; } };
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) { flushPara(); flushList(); continue; }
    const bullet = line.match(/^[-*\u2022]\s+(.*)$/);
    const numbered = line.match(/^\d+[.)]\s+(.*)$/);
    const heading = line.match(/^#{1,4}\s+(.*)$/);
    if (heading) { flushPara(); flushList(); root.append(h('h4', null, inline(heading[1]))); continue; }
    if (bullet || numbered) {
      flushPara();
      const tag = bullet ? 'ul' : 'ol';
      if (!list || list.tagName.toLowerCase() !== tag) { flushList(); list = h(tag); }
      list.append(h('li', null, inline((bullet || numbered)[1])));
      continue;
    }
    flushList();
    para.push(line);
  }
  flushPara();
  flushList();
  return root;
}

/* ------------------------------------------------------------------ status mapping */

const STATUS_TONES = {
  active: ['Active', 'success'],
  idle: ['Idle', 'warning'],
  deprecation_candidate: ['Deprecation candidate', 'danger'],
  ok: ['Healthy', 'success'],
  warning: ['Degraded', 'warning'],
  error: ['Error', 'danger'],
  unconfigured: ['Not configured', 'neutral'],
  pass: ['Pass', 'success'],
  warn: ['Warning', 'warning'],
  fail: ['Fail', 'danger'],
  ENFORCEABLE_ALLOWED: ['Enforceable', 'success'],
  CAPPED_BY_TOOL: ['Capped', 'warning'],
  BLOCKED_BY_ADMIN: ['Blocked by admin', 'danger'],
  ALL_AI_BLOCKED: ['All AI blocked', 'danger'],
  NOT_ENFORCEABLE: ['Not enforceable', 'info'],
  NO_ACCESS: ['No access', 'neutral'],
  UNKNOWN: ['Unknown', 'neutral'],
  block: ['Block', 'danger'],
  block_all: ['Block all AI', 'danger'],
  unblock_all: ['Restore AI access', 'success'],
  restore: ['Restore', 'success'],
  manual: ['Manual action', 'info'],
  review: ['Awaiting review', 'warning'],
  disallow: ['Block (rule)', 'danger'],
  none: ['No change', 'neutral'],
  blocked: ['Blocked', 'danger'],
  allowed: ['Allowed', 'success'],
  success: ['Success', 'success'],
  failed: ['Failed', 'danger'],
  partial: ['Partial', 'warning'],
  aborted: ['Aborted', 'warning'],
  dry_run: ['Dry run', 'info'],
  applied: ['Applied', 'success'],
  skipped: ['Skipped', 'neutral'],
  over_cap: ['Over cap', 'warning'],
  suspended: ['Suspended', 'danger'],
  enforced: ['Enforced', 'danger'],
  propagating: ['Propagating', 'info'],
  restoring: ['Restoring access (up to ~5 min)', 'info'],
  notify_only: ['Notify only', 'info'],
};

export function statusBadge(status, { size } = {}) {
  const def = STATUS_TONES[status];
  if (!def) return badge(String(status || DASH), 'neutral', { size });
  return badge(t(def[0]), def[1], { dot: true, size });
}

export function statusTone(status) {
  const def = STATUS_TONES[status];
  return def ? def[1] : 'neutral';
}
