/**
 * Motion helpers: number count-up, reveal-on-scroll and the enforcement effect shown after cap / block writes.
 * Everything is built with safe DOM helpers (no innerHTML) and honours prefers-reduced-motion.
 */
import { h, s } from './dom.js';
import { t } from './i18n.js';

export const REDUCED_MOTION = typeof window !== 'undefined' && window.matchMedia
  && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const NUM_RE = /^(.*?)(-?\d[\d,]*(?:\.\d+)?)(.*)$/s;

/**
 * Animates the numeric part of an already formatted value ("US$204.28", "58.2M", "1,130", "97%") from 0 (or the
 * previous value) to the final text, keeping the prefix, suffix, grouping and decimals. Non numeric text is left as is.
 */
export function countUpText(el, finalText, { duration = 950, delay = 0 } = {}) {
  if (!el) return;
  const text = String(finalText == null ? '' : finalText);
  const m = NUM_RE.exec(text);
  if (!m || REDUCED_MOTION) { el.textContent = text; return; }
  const [, prefix, numStr, suffix] = m;
  const target = Number(numStr.replace(/,/g, ''));
  if (!Number.isFinite(target) || target === 0) { el.textContent = text; return; }
  const decimals = (numStr.split('.')[1] || '').length;
  const grouped = numStr.includes(',');
  const prev = Number(el.dataset.countFrom || 0);
  el.dataset.countFrom = String(target);
  const fmtNum = (v) => {
    const fixed = v.toFixed(decimals);
    if (!grouped) return fixed;
    const [i, d] = fixed.split('.');
    const neg = i.startsWith('-');
    const digits = neg ? i.slice(1) : i;
    const g = digits.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return `${neg ? '-' : ''}${g}${d !== undefined ? `.${d}` : ''}`;
  };
  el.textContent = `${prefix}${fmtNum(prev)}${suffix}`;
  const start = () => {
    const t0 = performance.now();
    const step = (now) => {
      if (el.dataset.countFrom !== String(target)) return;
      const p = Math.min(1, (now - t0) / duration);
      const e = 1 - (1 - p) ** 3;
      el.textContent = p >= 1 ? text : `${prefix}${fmtNum(prev + (target - prev) * e)}${suffix}`;
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };
  if (delay > 0) setTimeout(start, delay); else start();
}

/** Adds .in-view once an element scrolls into view (CSS handles the actual transition). */
let revealObserver = null;
export function reveal(el, index = 0) {
  if (!el) return el;
  el.classList.add('reveal');
  el.style.setProperty('--ri', String(index));
  if (REDUCED_MOTION || typeof IntersectionObserver === 'undefined') {
    el.classList.add('in-view');
    return el;
  }
  if (!revealObserver) {
    revealObserver = new IntersectionObserver((entries) => {
      entries.forEach((en) => {
        if (en.isIntersecting) {
          en.target.classList.add('in-view');
          revealObserver.unobserve(en.target);
        }
      });
    }, { rootMargin: '0px 0px -6% 0px', threshold: 0.04 });
  }
  revealObserver.observe(el);
  return el;
}

/* ------------------------------------------------------------------ enforcement effect */

const BLOCK_RE = /(^|_)(block|disallow|suspend|deny)$/;
const UNBLOCK_RE = /(unblock|allow|restore|lift|release)/;
const SA_RE = /^[^\s:/@]+@[a-z0-9.-]+\.gserviceaccount\.com$/i;

function userScope(target) {
  return SA_RE.test(String(target || '').trim()) ? 'service_account' : 'user';
}

function isNonBlockingCap(body) {
  const onLimit = String(
    body.onLimit || body.on_limit
    || (body.capRule && (body.capRule.onLimit || body.capRule.on_limit))
    || '',
  ).toLowerCase();
  return onLimit === 'notify' || onLimit === 'review';
}

function classify(path, body, data) {
  const p = String(path || '');
  const b = body || {};
  const d = data || {};
  const action = String(b.action || '').toLowerCase();
  if (!p.includes('/governance/antigravity/')) return null;
  if (p.endsWith('/project-caps/lift')) return { kind: 'unblock', scope: 'project', target: b.projectId };
  if (p.endsWith('/project-caps/delete')) return { kind: 'release', scope: 'project', target: b.projectId };
  if (p.endsWith('/project-caps')) return { kind: 'cap', scope: 'project', target: b.projectId };
  if (p.endsWith('/user-action') || p.endsWith('/bulk-action') || p.endsWith('/groups/action')) {
    const n = Array.isArray(b.emails) ? b.emails.length : 0;
    const target = n ? t('{n} users', { n }) : (b.email || b.id || null);
    const sc = p.endsWith('/groups/action') ? 'group' : (n ? 'user' : userScope(target));
    if (action === 'limit') return isNonBlockingCap(b) ? null : { kind: 'cap', scope: sc, target };
    if (action === 'clear_rule') return { kind: 'release', scope: sc, target };
    if (action === 'disallow' || BLOCK_RE.test(action)) return { kind: 'block', scope: sc, target };
    if (UNBLOCK_RE.test(action)) {
      if (p.endsWith('/groups/action') && ((Array.isArray(d.stillBlocked) && d.stillBlocked.length > 0) || d.stillBlockedChecked === false)) {
        return null;
      }
      return { kind: 'unblock', scope: sc, target };
    }
    return null;
  }
  if (p.endsWith('/exceptions')) {
    const kind = String(b.type || b.kind || '').toLowerCase();
    const sc = userScope(b.email);
    if (kind === 'block') return { kind: 'block', scope: sc, target: b.email };
    if (kind === 'allow') return { kind: 'unblock', scope: sc, target: b.email };
    if (kind === 'limit') return isNonBlockingCap(b) ? null : { kind: 'cap', scope: sc, target: b.email };
    return null;
  }
  if (p.endsWith('/exceptions/delete')) return { kind: 'release', scope: userScope(b.email), target: b.email };
  if (p.endsWith('/groups/cap')) return isNonBlockingCap(b) ? null : { kind: 'cap', scope: 'group', target: b.id || b.groupId };
  return null;
}

const FX_TEXT = {
  block: ['Access blocked', 'IAM Deny v2 applied \u00b7 fully effective within 1-2 minutes'],
  unblock: ['Access restored', 'Deny entry removed \u00b7 usable again within 1-2 minutes'],
  release: ['Limit removed', 'Rule deleted \u00b7 affected users are restored automatically'],
  cap: ['Limit applied', 'New cap is enforced on the next usage check'],
};

function lockIcon(open) {
  const svg = s('svg', { viewBox: '0 0 24 24', width: 26, height: 26, 'aria-hidden': 'true', class: 'fx-lock' });
  svg.append(
    s('path', { class: ['fx-shackle', open ? 'open' : ''], d: 'M8 11V8a4 4 0 0 1 8 0v3', fill: 'none', 'stroke-width': 2, 'stroke-linecap': 'round' }),
    s('rect', { x: 5, y: 11, width: 14, height: 10, rx: 2.5, class: 'fx-body' }),
    s('circle', { cx: 12, cy: 16, r: 1.6, class: 'fx-key' }));
  return svg;
}

let fxHost = null;
export function enforcementFx({ kind, scope, target }) {
  if (!kind || typeof document === 'undefined') return;
  if (!fxHost || !fxHost.isConnected) {
    fxHost = h('div', { class: 'fx-host', 'aria-live': 'polite' });
    document.body.append(fxHost);
  }
  const [title, sub] = FX_TEXT[kind] || FX_TEXT.cap;
  const scopeLabel = scope === 'project' ? t('Project')
    : (scope === 'group' ? t('Group') : (scope === 'service_account' ? t('Service account') : t('User')));
  const card = h('div', { class: ['fx-card', `fx-${kind}`], role: 'status' },
    h('div', { class: 'fx-badge' }, h('span', { class: 'fx-ring' }), lockIcon(kind === 'unblock' || kind === 'release')),
    h('div', { class: 'fx-text' },
      h('div', { class: 'fx-title' }, t(title)),
      h('div', { class: 'fx-sub' }, target ? `${scopeLabel} \u00b7 ${target}` : scopeLabel),
      h('div', { class: 'fx-note' }, t(sub)),
      h('div', { class: 'fx-track' }, h('span', { class: 'fx-fill' }))));
  fxHost.append(card);
  const flash = h('div', { class: ['fx-flash', `fx-${kind}`], 'aria-hidden': 'true' });
  document.body.append(flash);
  setTimeout(() => flash.remove(), 900);
  setTimeout(() => card.classList.add('done'), REDUCED_MOTION ? 0 : 1500);
  setTimeout(() => card.classList.add('out'), 4200);
  setTimeout(() => card.remove(), 4700);
}

if (typeof window !== 'undefined') {
  window.addEventListener('cp:api-write', (ev) => {
    const d = ev.detail || {};
    const info = classify(d.path, d.body, d.data);
    if (info) enforcementFx(info);
  });
}
