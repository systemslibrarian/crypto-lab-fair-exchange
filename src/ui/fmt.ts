import { hexOf } from '../fx/bytes';
import { h } from './dom';

/** A long byte string shortened for display: first 12 and last 8 hex digits. */
export function short(b: Uint8Array | null): string {
  if (!b) return '—';
  const s = hexOf(b);
  return s.length <= 24 ? s : `${s.slice(0, 12)}…${s.slice(-8)}`;
}

/** Holdings as a two-row table: who holds the other's signature, checked by verifying it. */
export function holdingsTable(id: string, rows: readonly { who: string; what: string; holds: boolean }[]): HTMLElement {
  return h('div', { class: 'table-wrap' },
    h('table', { class: 'compare-table', id },
      h('caption', { class: 'sr-caption' }, 'What each party ends holding'),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Party'), h('th', { scope: 'col' }, 'Holds'), h('th', { scope: 'col' }, 'Verified'))),
      h('tbody', {}, ...rows.map((r) =>
        h('tr', { 'data-holder': r.who.toLowerCase(), 'data-holds': String(r.holds) },
          h('th', { scope: 'row' }, r.who),
          h('td', {}, r.what),
          h('td', {}, h('span', { class: r.holds ? 'pill pill-ok' : 'pill pill-bad' }, h('span', { 'aria-hidden': 'true' }, r.holds ? '✓ ' : '✕ '), r.holds ? 'valid signature' : 'nothing valid')),
        ))),
    ));
}

/** Snapshot of the controls a result was computed from, for retirement and the no-op guard. */
export const snapshot = (...els: (HTMLInputElement | HTMLSelectElement)[]): string => els.map((e) => (e instanceof HTMLInputElement && e.type === 'checkbox' ? String(e.checked) : e.value)).join('|');
