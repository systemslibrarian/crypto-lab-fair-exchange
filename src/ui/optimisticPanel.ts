import { hexOf } from '../fx/bytes';
import { blsSign } from '../fx/bls';
import { DEADLINE, makeWorld, NAME, outsiderChecks, runSchedule, type ExchangeRun, type ScheduleKey, type TranscriptRow } from '../fx/optimistic';
import { checkList } from './checks';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { holdingsTable } from './fmt';
import { wireRun } from './run';

export const SCHEDULE_LABELS = {
  honest: 'Both honest: four flows, no TTP',
  bobWithholds: 'Bob keeps σ_A and never sends σ_B → Alice resolves',
  aliceAborts: 'Bob never sends his escrow → Alice aborts',
  abortThenResolve: 'Race: Alice aborts, then Bob tries to resolve',
  resolveThenAbort: 'Race: Bob resolves first, then Alice aborts',
  badVes: 'Bob sends an escrow that fails the pairing check',
  bobResolves: 'Bob resolves early; Alice has not come back yet',
  bobResolvesAliceCollects: 'Bob resolves early; Alice collects his deposit in time',
  bobResolvesAliceLate: 'Bob resolves early; Alice comes back after the deadline',
} as const satisfies Partial<Record<ScheduleKey, string>>;
type Key = keyof typeof SCHEDULE_LABELS;

/** The outcome line (review F2): both hold, neither holds, recoverable, or unfair. */
export function outcomeVerdict(r: ExchangeRun): HTMLElement {
  const v = r.outcome === 'both-hold'
    ? verdict('pass', `FAIR — both hold the other’s signature${r.ttpReceived ? ', the TTP settling the dispute' : ', and the TTP was never contacted'}.`)
    : r.outcome === 'neither-holds'
      ? verdict('pass', 'FAIR — neither holds the other’s signature; the exchange was called off for both.')
      : r.outcome === 'recoverable'
        ? verdict('alarm', `NOT YET FAIR, BUT RECOVERABLE — ${NAME[r.entitlement!.who === 'alice' ? 'bob' : 'alice']} holds the other’s signature; ${NAME[r.entitlement!.who]} holds nothing yet, but the TTP holds a valid deposit for ${r.entitlement!.who === 'alice' ? 'her' : 'him'} until tick ${r.entitlement!.until}. Fair only if it is collected by then.`)
        : verdict('alarm', 'UNFAIR — one party holds the other’s signature, and the other has nothing to collect.');
  v.setAttribute('data-verdict', r.outcome);
  return v;
}

/** Steps a curated schedule lets its deviating party take against the honest-party rules (review F1). */
export function deviationNote(id: string, r: ExchangeRun): HTMLElement | '' {
  if (!r.deviating.length) return note('info', h('span', { id, 'data-deviating': 'none' }, 'Every party in this run is held to the honest-party rules: each step was checked against them before it was taken.'));
  const who = r.deviating.map((p) => NAME[p]).join(' and ');
  const n = r.transcript.filter((t) => t.deviation).length;
  return note('caveat', h('span', { id, 'data-deviating': r.deviating.join(' '), 'data-bypassed': String(n) },
    `A curated attack schedule: ${who} deviates. ${n === 0 ? `None of ${who}’s steps here breaks an honest-party rule (withholding is simply not acting).` : `${n} of ${who}’s steps ${n === 1 ? 'bypasses' : 'bypass'} an honest-party rule, marked “deviates” below.`} Every other party is held to the rules.`));
}

const WHO: Record<string, string> = { alice: 'Alice', bob: 'Bob', ttp: 'TTP' };

export function transcriptList(id: string, rows: readonly TranscriptRow[]): HTMLElement {
  return h('ol', { class: 'msg-list', id, role: 'list', 'aria-label': 'Messages, in order' },
    ...rows.map((r) => h('li', { class: `msg${r.from === 'ttp' || r.to === 'ttp' ? ' msg-ttp' : ''}${r.delivered ? '' : ' msg-lost'}`, 'data-label': r.label, 'data-delivered': String(r.delivered) },
      h('p', { class: 'msg-head' }, h('span', { class: 'msg-tick' }, `tick ${r.tick}`), ' ', `${WHO[r.from]} → ${WHO[r.to]}: `, h('strong', {}, r.label), r.delivered ? '' : h('span', { class: 'msg-flag' }, ' — not delivered')),
      h('p', {}, r.detail),
      r.deviation ? h('p', { class: 'msg-deviation', 'data-deviation': 'true' }, h('span', { class: 'msg-flag' }, 'Deviates: '), `${WHO[r.from]} breaks an honest-party rule here — ${r.deviation}.`) : '',
      r.checks.length ? checkList(`${id}-c${rows.indexOf(r)}`, r.checks, `Checks on message ${rows.indexOf(r) + 1}`) : '',
    )));
}

export function runData(r: ExchangeRun): unknown {
  const w = r.world;
  return {
    contract: hexOf(w.contract), txid: hexOf(w.txid), deadline: w.deadline,
    alicePublicKey: hexOf(w.keys.alice.publicKey), bobPublicKey: hexOf(w.keys.bob.publicKey),
    ttpG1Key: hexOf(w.adj.g1Key), ttpG2Key: hexOf(w.adj.g2Key), ttpStatementKey: hexOf(w.ttpSigner.publicKey),
    escrows: Object.fromEntries(Object.entries(r.escrows).map(([k, v]) => [k, { omega: hexOf(v.omega), mu: hexOf(v.mu) }])),
    aliceHolds: r.aliceHolds ? hexOf(r.aliceHolds) : null, bobHolds: r.bobHolds ? hexOf(r.bobHolds) : null,
    aliceHasBobs: r.aliceHasBobs, bobHasAlices: r.bobHasAlices, ttpReceived: r.ttpReceived, ttpSeen: r.ttpSeen,
    behaviour: r.behaviour, outcome: r.outcome, entitlement: r.entitlement, judgedAt: r.judgedAt, deviating: r.deviating,
    transcript: r.transcript.map((t) => ({ tick: t.tick, from: t.from, to: t.to, label: t.label, delivered: t.delivered, deviation: t.deviation ?? null, checks: t.checks.map((c) => ({ key: c.key, ok: c.ok })) })),
  };
}

export function renderOptimisticPanel(root: HTMLElement): void {
  const schedule = select('op-schedule', Object.entries(SCHEDULE_LABELS) as [string, string][], 'honest');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'op-run' }, 'Run the exchange');
  const out = h('div', { id: 'op-out', 'aria-live': 'polite' });

  const render = (): void => {
    const key = schedule.value as Key;
    const w = makeWorld();
    const r = runSchedule(key, { mode: 'honest' }, w);
    const allOk = r.checks.every((c) => c.ok);
    const extracted = key === 'bobWithholds' && r.aliceHolds ? hexOf(r.aliceHolds) === hexOf(blsSign(w.keys.bob.x, w.contract)) : null;
    const charlie = r.escrows.alice ? outsiderChecks(w, r.escrows.alice) : false;
    out.replaceChildren(
      deviationNote('op-deviating', r),
      transcriptList('op-transcript', r.transcript),
      h('div', { class: 'ttp-box', id: 'op-ttp' },
        h('h3', {}, 'What the TTP saw'),
        h('p', {}, 'Messages received: ', h('strong', { 'data-field': 'ttp-received' }, String(r.ttpReceived)), r.ttpReceived === 0 ? ' — the honest path never touches it, so it learns nothing about either signature.' : '.'),
        r.ttpSeen.length ? h('ul', { class: 'plain-list', role: 'list' }, ...r.ttpSeen.map((s) => h('li', {}, s))) : h('p', { 'data-field': 'ttp-empty' }, 'Its log for this transaction is empty.'),
      ),
      extracted === null ? '' : h('p', { id: 'op-extracted', 'data-equal': String(extracted) }, extracted
        ? '✓ The signature the TTP extracted from Bob’s escrow is byte-for-byte the σ_B Bob would have sent: BLS signatures are deterministic, so nobody can tell it came from the TTP.'
        : '✕ The extracted signature differs from the one Bob would have sent.'),
      holdingsTable('op-holdings', [
        { who: 'Alice', what: 'Bob’s BLS signature on the contract', holds: r.aliceHasBobs },
        { who: 'Bob', what: 'Alice’s BLS signature on the contract', holds: r.bobHasAlices },
      ]),
      outcomeVerdict(r),
      r.outcome === 'recoverable' || key.startsWith('bobResolves')
        ? h('p', { class: 'callout callout-info', id: 'op-deadline' }, `The deadline (tick ${DEADLINE}) governs every TTP service: new aborts, new resolves, and collecting a deposit already on record. ${r.outcome === 'recoverable' ? 'This outcome was judged at tick ' + r.judgedAt + '.' : ''}`)
        : '',
      allOk ? '' : h('p', { class: 'callout callout-info', id: 'op-caught' }, 'A check failed above — and it failed safe: the party who made it stopped, and the honest TTP refused what did not check out.'),
      h('div', { class: 'callout callout-info', id: 'op-abuse' },
        h('p', {}, h('strong', {}, 'Not abuse-free. '), `Charlie, an outsider, runs the same pairing check on Alice’s escrow VES_A: ${charlie ? '✓ it verifies' : '✕ it does not verify'}. So Bob can show anyone that Alice is committed to the contract while he is not yet — Boneh, Gentry, Lynn and Shacham note their construction is not abuse-free in the sense of Garay, Jakobsson and MacKenzie.`),
      ),
      rawData('op-raw', 'This exchange as data', runData(r)),
    );
  };

  const go = wireRun({ run, out, inputs: [schedule], retired: 'The schedule changed, so the exchange above was retired. Press “Run the exchange” to run it again.', render });
  root.replaceChildren(
    panelIntro(
      'Optimistic exchange',
      'Bring in a trusted third party (TTP) — but only for disputes. Each party first sends an escrow: its signature locked so that only the TTP could unlock it, in a form the other side can still check is genuine. Then they swap the signatures themselves. If one side stops, the other takes the escrow to the TTP.',
      `The escrow here is the verifiably encrypted signature of Boneh, Gentry, Lynn and Shacham on BLS12-381 (adapted to a curve with no map from G2 to G1): an ElGamal encryption of a BLS signature under the TTP’s key, checked with one pairing equation. Abort and resolve are a state machine in the style of Asokan, Shoup and Waidner, not their protocol verbatim: an abort blocks every later resolve, and a resolve turns a later abort into a hand-over. The TTP keeps one record per transaction and answers requests until tick ${DEADLINE}.`,
    ),
    note('info', 'The four flows: 1 Alice → Bob VES_A; 2 Bob → Alice VES_B; 3 Alice → Bob σ_A; 4 Bob → Alice σ_B. The honest-party rules, enforced for every party a schedule does not name as deviating: Alice sends σ_A only after checking VES_B and before the deadline, and never after going to the TTP; Bob sends σ_B only after verifying σ_A; Alice may abort only before sending σ_A, and resolves only after; Bob resolves only after sending VES_B; nobody repeats a request the TTP has answered.'),
    h('div', { class: 'controls' }, control('op-schedule', 'Schedule', selectWrap(schedule), 'Each run makes fresh BLS keys for Alice, Bob and the TTP.')),
    h('div', { class: 'action-row' }, run),
    out,
    note('caveat', h('span', {}, 'Built for this page: BGLS assume a map ψ from G2 to G1 that BLS12-381 does not have, so the TTP publishes its key in both groups and everyone checks the two agree with a pairing. Time is a simulated clock; there is no network. For Asokan–Shoup–Waidner’s own Protocol E — a Schnorr promise, an RSA-OAEP escrow and a cut-and-choose verifiable escrow — see the ', h('a', { href: 'https://crypto-lab.systemslibrarian.dev/learn/fair-exchange/' }, 'Fair Exchange workshop'), '.')),
    h('div', { class: 'callout callout-info', id: 'op-scope' },
      h('p', {}, h('strong', {}, 'What a passing pairing check proves. '), 'That an escrow is valid: it opens, for the TTP, to the signer’s signature on this contract. It is not a proof that the exchange is fair, and the protocol is not abuse-free.'),
      h('p', {}, 'What this page assumes and does not build:'),
      h('ul', { class: 'plain-list', id: 'op-assumptions', role: 'list' },
        h('li', {}, 'Authenticated identities: the keys in the contract really are Alice’s, Bob’s and the TTP’s (a proof of possession shows only that someone holds each key).'),
        h('li', {}, 'Authenticated, resilient channels: every request reaches the TTP and every answer comes back, unaltered, in time.'),
        h('li', {}, 'Persistent, atomic records: the TTP never forgets a record, and an abort and a resolve cannot both take effect.'),
        h('li', {}, 'Availability: the TTP answers before the deadline.'),
        h('li', {}, 'Honesty of the TTP, and of every party not named as deviating.'),
      ),
    ),
    threatModel({
      attacker: 'Either party: stopping, sending a bad escrow, or racing the other to the TTP.',
      access: 'The messages of the protocol and the TTP’s abort and resolve services.',
      trusted: 'The TTP (honest, reachable before the deadline, keeping durable and atomic records), the binding of each key to its owner, and the channels to the TTP.',
      success: 'Ending with the other’s signature while the other ends with nothing to hold or to collect.',
      notShown: 'What happens when the TTP is not trustworthy or not reachable: exhibit 04. Forged identities, lost records and tampered channels are not simulated.',
    }),
  );
  go();
}
