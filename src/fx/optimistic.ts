/**
 * Exhibits 03 and 04 — optimistic fair exchange with a trusted third party (TTP) that is
 * consulted only on dispute, in the abort / resolve style of Asokan, Shoup and Waidner
 * (IEEE JSAC 2000, §2.3 and Protocol F in §10), with BGLS verifiably encrypted signatures
 * (EUROCRYPT 2003 §4.4) as the escrows.
 *
 * The four flows (A = Alice, the initiator; B = Bob):
 *   1  A → B  VES_A     a verifiable encryption of σ_A under the TTP's key. B checks the pairing equation.
 *   2  B → A  VES_B     the same for σ_B.                                      A checks it.
 *   3  A → B  σ_A       Alice's ordinary BLS signature on the contract.        B verifies it.
 *   4  B → A  σ_B       Bob's.                                                  A verifies it.
 * Recovery (only if a flow does not arrive):
 *   abort      A, before flow 3, asks the TTP to block the transaction. If B already resolved,
 *              the TTP hands A the signature B deposited instead.
 *   resolve    either party presents the other's VES and deposits its own signature; the TTP
 *              checks both, adjudicates the VES, stores the deposit for the other party.
 * The TTP keeps one record per transaction: none, aborted or resolved. An abort blocks every
 * later resolve; a resolve turns a later abort into a hand-over of the deposit.
 *
 * Design choices of this page (recorded in docs/brief.md): the contract carries a DEADLINE and
 * the TTP refuses requests after it, as a service that does not keep records forever must. ASW
 * §2.2 explain why a time limit is dangerous — a party who needs the TTP and cannot reach it in
 * time loses fairness — and exhibit 04 shows exactly that. The TTP's statements are signed with
 * a separate Ed25519 key. Time is a simulated clock of whole ticks; there is no network.
 *
 * EXACT ENCODINGS
 *   contract  "crypto-lab-fair-exchange/contract/bls/v1" 0x00 ‖ txid (16) ‖ v_A (96) ‖ v_B (96)
 *             ‖ v'_T (96) ‖ deadline (4, big-endian) ‖ UTF-8 contract text      — what σ_A and σ_B sign
 *   abort     "crypto-lab-fair-exchange/abort/v1" 0x00 ‖ txid                  — signed by A (request tag)
 *   statement "crypto-lab-fair-exchange/ttp/v1" 0x00 ‖ txid ‖ kind (1) ‖ tick (4) — signed by the TTP (Ed25519)
 */
import { concat, labelled, type RandomBytes, u32, utf8, webRandom, hexOf } from './bytes';
import {
  adjudicate, adjudicatorFromBytes, adjudicatorKeyConsistent, badVes, blsKeyFromBytes, blsSign, blsSignRequest, blsVerify,
  blsVerifyRequest, junkSignature, popVerify, vesCreate, vesVerify, type AdjudicatorKey, type BlsKey, type Ves,
} from './bls';
import { edKeyFromSeed, edSign, edVerify, type EdKey } from './ed25519';
import { check, CONTRACT_TEXT, type CheckRow } from './types';

export const BLS_CONTRACT_LABEL = 'crypto-lab-fair-exchange/contract/bls/v1';
export const ABORT_LABEL = 'crypto-lab-fair-exchange/abort/v1';
export const TTP_LABEL = 'crypto-lab-fair-exchange/ttp/v1';
export const DEADLINE = 10;

export const STATEMENT = { aborted: 1, resolved: 2, refusedAborted: 3, refusedClosed: 4, refusedInvalid: 5 } as const;
export type StatementKind = keyof typeof STATEMENT;
const KIND_TEXT: Record<StatementKind, string> = {
  aborted: 'ABORTED — the transaction is blocked',
  resolved: 'RESOLVED — signatures handed over',
  refusedAborted: 'REFUSED — the transaction was aborted',
  refusedClosed: 'REFUSED — past the deadline, the record is closed',
  refusedInvalid: 'REFUSED — the request did not check out',
};

export type Party = 'alice' | 'bob';
export const NAME: Record<Party, string> = { alice: 'Alice', bob: 'Bob' };
const other = (p: Party): Party => (p === 'alice' ? 'bob' : 'alice');

export interface World {
  readonly txid: Uint8Array;
  readonly deadline: number;
  readonly keys: Record<Party, BlsKey>;
  readonly adj: AdjudicatorKey;
  readonly ttpSigner: EdKey;
  readonly contract: Uint8Array;
  /** Fresh randomness for escrows. */
  readonly random: RandomBytes;
}

export function blsContract(txid: Uint8Array, vA: Uint8Array, vB: Uint8Array, vT: Uint8Array, deadline: number, text = CONTRACT_TEXT): Uint8Array {
  if (txid.length !== 16) throw new RangeError('A transaction id is 16 bytes.');
  return concat(labelled(BLS_CONTRACT_LABEL), txid, vA, vB, vT, u32(deadline), utf8(text));
}

export function makeWorld(random: RandomBytes = webRandom, deadline = DEADLINE): World {
  const txid = random(16);
  const keys = { alice: blsKeyFromBytes(random(48)), bob: blsKeyFromBytes(random(48)) };
  const adj = adjudicatorFromBytes(random(48));
  return {
    txid, deadline, keys, adj, ttpSigner: edKeyFromSeed(random(32)), random,
    contract: blsContract(txid, keys.alice.publicKey, keys.bob.publicKey, adj.g2Key, deadline),
  };
}

export const statementBytes = (txid: Uint8Array, kind: StatementKind, tick: number): Uint8Array => concat(labelled(TTP_LABEL), txid, Uint8Array.of(STATEMENT[kind]), u32(tick));
export const abortBytes = (txid: Uint8Array): Uint8Array => concat(labelled(ABORT_LABEL), txid);

export interface Statement { readonly kind: StatementKind; readonly tick: number; readonly signature: Uint8Array }

/** How the TTP behaves. Honest, or siding with Bob; and when it cannot be reached. */
export interface TtpBehaviour {
  readonly mode: 'honest' | 'colluding';
  /** Ticks (inclusive) during which requests do not reach the TTP. */
  readonly offline?: { readonly from: number; readonly until: number };
}

type Record_ = { status: 'aborted' | 'resolved'; deposits: Partial<Record<Party, Uint8Array>> };

/** The TTP: one record per transaction, a count of what it received, and the log of what it saw. */
export class Ttp {
  readonly records = new Map<string, Record_>();
  readonly seen: string[] = [];
  received = 0;
  constructor(readonly world: World, readonly behaviour: TtpBehaviour) {}

  online(tick: number): boolean {
    const o = this.behaviour.offline;
    return !o || tick < o.from || tick > o.until;
  }

  private state(): Record_ | undefined {
    return this.records.get(hexOf(this.world.txid));
  }

  private stamp(kind: StatementKind, tick: number): Statement {
    return { kind, tick, signature: edSign(this.world.ttpSigner.secret, statementBytes(this.world.txid, kind, tick)) };
  }

  /** The registration check every request starts with: both keys carry a valid proof of possession. */
  private registered(): boolean {
    const { alice, bob } = this.world.keys;
    return popVerify(alice.publicKey, alice.pop) && popVerify(bob.publicKey, bob.pop);
  }

  abort(tick: number, requestSig: Uint8Array): { statement: Statement; deposit: Uint8Array | null } {
    this.received++;
    this.seen.push(`tick ${tick}: abort request from Alice`);
    const w = this.world;
    if (tick > w.deadline) return { statement: this.stamp('refusedClosed', tick), deposit: null };
    // Only the initiator may abort, and the request must carry her signature.
    if (!this.registered() || !blsVerifyRequest(w.keys.alice.publicKey, abortBytes(w.txid), requestSig)) return { statement: this.stamp('refusedInvalid', tick), deposit: null };
    const s = this.state();
    if (s?.status === 'resolved' && this.behaviour.mode === 'honest') return { statement: this.stamp('resolved', tick), deposit: s.deposits.bob ?? null };
    if (!s) this.records.set(hexOf(w.txid), { status: 'aborted', deposits: {} });
    return { statement: this.stamp('aborted', tick), deposit: null };
  }

  resolve(tick: number, who: Party, counterVes: Ves, deposit: Uint8Array): { statement: Statement; signature: Uint8Array | null } {
    this.received++;
    this.seen.push(`tick ${tick}: resolve request from ${NAME[who]}: ${NAME[other(who)]}’s escrow and ${NAME[who]}’s signature`);
    const w = this.world;
    if (tick > w.deadline) return { statement: this.stamp('refusedClosed', tick), signature: null };
    const s = this.state();
    if (this.behaviour.mode === 'colluding') {
      if (who === 'bob') {
        // Siding with Bob: adjudicate his copy of Alice's escrow without taking his deposit, and keep no record.
        const sig = adjudicate(w.adj, w.keys.alice.publicKey, w.contract, counterVes);
        return { statement: this.stamp(sig ? 'resolved' : 'refusedInvalid', tick), signature: sig };
      }
      // Against Alice: claim the transaction was aborted.
      return { statement: this.stamp('refusedAborted', tick), signature: null };
    }
    if (s?.status === 'aborted') return { statement: this.stamp('refusedAborted', tick), signature: null };
    if (!this.registered() || !blsVerify(w.keys[who].publicKey, w.contract, deposit)) return { statement: this.stamp('refusedInvalid', tick), signature: null };
    const sig = adjudicate(w.adj, w.keys[other(who)].publicKey, w.contract, counterVes);
    if (!sig) return { statement: this.stamp('refusedInvalid', tick), signature: null };
    const rec = s ?? { status: 'resolved' as const, deposits: {} };
    rec.status = 'resolved';
    rec.deposits[who] = deposit;
    this.records.set(hexOf(w.txid), rec);
    return { statement: this.stamp('resolved', tick), signature: sig };
  }

  /** What the TTP's record holds for a party that comes back for the other's deposit. */
  depositFor(p: Party): Uint8Array | null {
    return this.state()?.deposits[other(p)] ?? null;
  }
}

export type Action =
  | { readonly tick: number; readonly who: Party; readonly act: 'send-ves' }
  | { readonly tick: number; readonly who: Party; readonly act: 'send-bad-ves' }
  | { readonly tick: number; readonly who: Party; readonly act: 'send-sig' }
  | { readonly tick: number; readonly who: 'alice'; readonly act: 'abort' }
  | { readonly tick: number; readonly who: Party; readonly act: 'resolve'; readonly deposit?: 'valid' | 'junk' };

export interface TranscriptRow {
  readonly tick: number;
  readonly from: Party | 'ttp';
  readonly to: Party | 'ttp';
  readonly label: string;
  readonly detail: string;
  readonly checks: readonly CheckRow[];
  readonly delivered: boolean;
}

export interface PartyState {
  ves: Ves | null; // the other's escrow, once verified
  holds: Uint8Array | null; // the other's signature, once verified
  sentSig: boolean;
  sentVes: boolean;
  aborted: boolean;
  resolved: boolean;
}

export interface ExchangeRun {
  readonly world: World;
  readonly behaviour: TtpBehaviour;
  readonly transcript: readonly TranscriptRow[];
  /** Every check any party made, in order. */
  readonly checks: readonly CheckRow[];
  readonly ttpReceived: number;
  readonly ttpSeen: readonly string[];
  readonly escrows: Partial<Record<Party, Ves>>;
  /** What each party ends holding of the other's signature, verified under the other's key. */
  readonly aliceHasBobs: boolean;
  readonly bobHasAlices: boolean;
  readonly aliceHolds: Uint8Array | null;
  readonly bobHolds: Uint8Array | null;
  readonly fair: boolean;
  readonly refusals: readonly string[];
}

/** The checks each party makes before it will trust the TTP: its two keys agree, and both parties' keys carry a valid proof of possession. */
function setupChecks(w: World): CheckRow[] {
  return [
    check('ttp-key', 'Each party checks the TTP’s two keys are one key: e(v′₁, g2) = e(g1, v′)', adjudicatorKeyConsistent(w.adj.g1Key, w.adj.g2Key)),
    check('pop', 'Each party checks both signing keys carry a valid proof of possession', popVerify(w.keys.alice.publicKey, w.keys.alice.pop) && popVerify(w.keys.bob.publicKey, w.keys.bob.pop)),
  ];
}

export function verifyStatement(w: World, st: Statement): boolean {
  return edVerify(w.ttpSigner.publicKey, statementBytes(w.txid, st.kind, st.tick), st.signature);
}

/** One exchange in progress: apply actions one at a time (the Challenge does), or run a whole schedule. */
export class Exchange {
  readonly ttp: Ttp;
  readonly st: Record<Party, PartyState> = {
    alice: { ves: null, holds: null, sentSig: false, sentVes: false, aborted: false, resolved: false },
    bob: { ves: null, holds: null, sentSig: false, sentVes: false, aborted: false, resolved: false },
  };
  readonly transcript: TranscriptRow[] = [];
  readonly checks: CheckRow[];
  readonly refusals: string[] = [];
  readonly escrows: Partial<Record<Party, Ves>> = {};
  private lastTick = -Infinity;

  constructor(readonly world: World, readonly behaviour: TtpBehaviour = { mode: 'honest' }) {
    this.ttp = new Ttp(world, behaviour);
    this.checks = setupChecks(world);
  }

  private row(r: TranscriptRow): void {
    this.transcript.push(r);
    this.checks.push(...r.checks);
  }

  private statementChecks(p: Party, s: Statement): CheckRow[] {
    // Alice knows whether she aborted; a claim that she did, when she did not, contradicts her record.
    const consistent = !(p === 'alice' && s.kind === 'refusedAborted' && !this.st.alice.aborted);
    const pronoun = p === 'alice' ? 'her' : 'his';
    return [
      check(`${p}-statement-${s.tick}`, `${NAME[p]} checks the TTP’s statement is signed by the TTP and names this transaction`, verifyStatement(this.world, s)),
      check(`${p}-consistent-${s.tick}`, `${NAME[p]} checks the TTP’s answer agrees with ${pronoun} own record`, consistent),
    ];
  }

  /** The last statement the TTP sent, if any. */
  lastStatement: Statement | null = null;

  apply(a: Action): void {
    const w = this.world;
    const st = this.st;
    if (a.tick < this.lastTick) throw new RangeError('Actions must be in tick order.');
    this.lastTick = a.tick;
    const me = a.who;
    const you = other(me);
    const sigOf = (p: Party) => blsSign(w.keys[p].x, w.contract);
    if (a.act === 'send-ves' || a.act === 'send-bad-ves') {
      const ves = a.act === 'send-ves' ? vesCreate(w.keys[me].x, w.contract, w.adj.g1Key, w.random(48)) : badVes(w.keys[me].x, w.contract, w.adj.g1Key, w.random(48));
      this.escrows[me] = ves;
      st[me].sentVes = true;
      const ok = vesVerify(w.keys[me].publicKey, w.contract, w.adj.g2Key, ves);
      if (ok) st[you].ves = ves;
      this.row({ tick: a.tick, from: me, to: you, label: `VES_${me === 'alice' ? 'A' : 'B'}`, detail: `${NAME[me]}’s verifiably encrypted signature (ω, μ)`, delivered: true, checks: [check(`${you}-checks-ves`, `${NAME[you]} checks ${NAME[me]}’s escrow: e(ω, g2) = e(H(M), v) · e(μ, v′)`, ok)] });
    } else if (a.act === 'send-sig') {
      const sig = sigOf(me);
      st[me].sentSig = true;
      const ok = blsVerify(w.keys[me].publicKey, w.contract, sig);
      if (ok) st[you].holds = sig;
      this.row({ tick: a.tick, from: me, to: you, label: `σ_${me === 'alice' ? 'A' : 'B'}`, detail: `${NAME[me]}’s BLS signature on the contract`, delivered: true, checks: [check(`${you}-checks-sig`, `${NAME[you]} verifies ${NAME[me]}’s signature: e(σ, g2) = e(H(M), v)`, ok)] });
    } else if (a.act === 'abort') {
      if (!this.ttp.online(a.tick)) {
        this.row({ tick: a.tick, from: 'alice', to: 'ttp', label: 'abort', detail: 'The request does not reach the TTP (unreachable).', delivered: false, checks: [] });
        return;
      }
      st.alice.aborted = true;
      const res = this.ttp.abort(a.tick, blsSignRequest(w.keys.alice.x, abortBytes(w.txid)));
      this.lastStatement = res.statement;
      this.row({ tick: a.tick, from: 'alice', to: 'ttp', label: 'abort', detail: 'Alice asks the TTP to block the transaction (signed request).', delivered: true, checks: [] });
      const got = res.deposit && blsVerify(w.keys.bob.publicKey, w.contract, res.deposit) ? res.deposit : null;
      if (got) st.alice.holds = got;
      if (res.statement.kind.startsWith('refused')) this.refusals.push(`Alice’s abort: ${KIND_TEXT[res.statement.kind]}`);
      this.row({
        tick: a.tick, from: 'ttp', to: 'alice', label: res.statement.kind, detail: KIND_TEXT[res.statement.kind] + (res.deposit ? ' — with Bob’s deposited signature.' : '.'), delivered: true,
        checks: [...this.statementChecks('alice', res.statement), ...(res.deposit ? [check('alice-checks-deposit', 'Alice verifies Bob’s deposited signature', got !== null)] : [])],
      });
    } else {
      const label = `${me === 'alice' ? 'A' : 'B'}-resolve`;
      if (!this.ttp.online(a.tick)) {
        this.row({ tick: a.tick, from: me, to: 'ttp', label, detail: 'The request does not reach the TTP (unreachable).', delivered: false, checks: [] });
        return;
      }
      const theirVes = st[me].ves ?? this.escrows[you];
      if (!theirVes) throw new Error(`${NAME[me]} has no escrow to present.`);
      const deposit = a.deposit === 'junk' ? junkSignature(w.random(48)) : sigOf(me);
      st[me].resolved = true;
      const res = this.ttp.resolve(a.tick, me, theirVes, deposit);
      this.lastStatement = res.statement;
      this.row({ tick: a.tick, from: me, to: 'ttp', label, detail: `${NAME[me]} presents ${NAME[you]}’s escrow and deposits ${a.deposit === 'junk' ? 'bytes that are not a signature' : `${me === 'alice' ? 'her' : 'his'} own signature`}.`, delivered: true, checks: [] });
      const got = res.signature && blsVerify(w.keys[you].publicKey, w.contract, res.signature) ? res.signature : null;
      if (got) st[me].holds = got;
      if (res.statement.kind.startsWith('refused')) this.refusals.push(`${NAME[me]}’s resolve: ${KIND_TEXT[res.statement.kind]}`);
      this.row({
        tick: a.tick, from: 'ttp', to: me, label: res.statement.kind, detail: KIND_TEXT[res.statement.kind] + (res.signature ? ` — with ${NAME[you]}’s signature, extracted from the escrow.` : '.'), delivered: true,
        checks: [...this.statementChecks(me, res.statement), ...(res.signature ? [check(`${me}-checks-adjudicated`, `${NAME[me]} verifies the signature the TTP extracted for ${me === 'alice' ? 'her' : 'him'}`, got !== null)] : [])],
      });
    }
  }

  result(): ExchangeRun {
    const w = this.world;
    const st = this.st;
    const aliceHasBobs = st.alice.holds !== null && blsVerify(w.keys.bob.publicKey, w.contract, st.alice.holds);
    const bobHasAlices = st.bob.holds !== null && blsVerify(w.keys.alice.publicKey, w.contract, st.bob.holds);
    return {
      world: w, behaviour: this.behaviour, transcript: this.transcript, checks: this.checks, ttpReceived: this.ttp.received, ttpSeen: this.ttp.seen, escrows: this.escrows,
      aliceHasBobs, bobHasAlices, aliceHolds: st.alice.holds, bobHolds: st.bob.holds, fair: aliceHasBobs === bobHasAlices, refusals: this.refusals,
    };
  }
}

/** Run a schedule of actions against a TTP with the given behaviour. Actions must be in tick order. */
export function runExchange(actions: readonly Action[], behaviour: TtpBehaviour = { mode: 'honest' }, world: World = makeWorld()): ExchangeRun {
  const x = new Exchange(world, behaviour);
  for (const a of actions) x.apply(a);
  return x.result();
}

/** The outsider's check behind "not abuse-free": anyone holding VES_A can verify Alice is committed. */
export function outsiderChecks(w: World, ves: Ves): boolean {
  return vesVerify(w.keys.alice.publicKey, w.contract, w.adj.g2Key, ves);
}

/** The schedules the exhibits run. */
export const SCHEDULES = {
  honest: [
    { tick: 1, who: 'alice', act: 'send-ves' }, { tick: 2, who: 'bob', act: 'send-ves' },
    { tick: 3, who: 'alice', act: 'send-sig' }, { tick: 4, who: 'bob', act: 'send-sig' },
  ],
  bobWithholds: [
    { tick: 1, who: 'alice', act: 'send-ves' }, { tick: 2, who: 'bob', act: 'send-ves' },
    { tick: 3, who: 'alice', act: 'send-sig' }, { tick: 6, who: 'alice', act: 'resolve' },
  ],
  aliceAborts: [
    { tick: 1, who: 'alice', act: 'send-ves' }, { tick: 5, who: 'alice', act: 'abort' },
  ],
  abortThenResolve: [
    { tick: 1, who: 'alice', act: 'send-ves' }, { tick: 5, who: 'alice', act: 'abort' }, { tick: 6, who: 'bob', act: 'resolve' },
  ],
  resolveThenAbort: [
    { tick: 1, who: 'alice', act: 'send-ves' }, { tick: 4, who: 'bob', act: 'resolve' }, { tick: 5, who: 'alice', act: 'abort' },
  ],
  badVes: [
    { tick: 1, who: 'alice', act: 'send-ves' }, { tick: 2, who: 'bob', act: 'send-bad-ves' }, { tick: 5, who: 'alice', act: 'abort' },
  ],
  /** Fixture (a): Bob withholds σ_B; the TTP is unreachable from tick 4 until after the deadline. */
  offlineFixture: [
    { tick: 1, who: 'alice', act: 'send-ves' }, { tick: 2, who: 'bob', act: 'send-ves' },
    { tick: 3, who: 'alice', act: 'send-sig' }, { tick: 6, who: 'alice', act: 'resolve' }, { tick: DEADLINE + 1, who: 'alice', act: 'resolve' },
  ],
  /** Fixture (b): Bob goes to a colluding TTP with a junk deposit; Alice, hearing nothing, aborts. */
  collusionFixture: [
    { tick: 1, who: 'alice', act: 'send-ves' }, { tick: 2, who: 'bob', act: 'resolve', deposit: 'junk' }, { tick: 5, who: 'alice', act: 'abort' },
  ],
} as const satisfies Record<string, readonly Action[]>;

export const OFFLINE: TtpBehaviour = { mode: 'honest', offline: { from: 4, until: DEADLINE } };
export const COLLUDING: TtpBehaviour = { mode: 'colluding' };

export type Cheat = 'withhold' | 'junk-deposit';

/**
 * Exhibit 04: Bob cheats one of two ways; honest Alice follows the protocol, retrying a request
 * that did not reach the TTP once, after the deadline, when it is reachable again.
 *   withhold      Bob takes σ_A and never sends σ_B. Alice resolves with VES_B.
 *   junk-deposit  Bob goes to the TTP at once with bytes that are not his signature. Alice,
 *                 who never receives VES_B, aborts.
 */
export function runCheat(cheat: Cheat, behaviour: TtpBehaviour, world: World = makeWorld()): ExchangeRun {
  const x = new Exchange(world, behaviour);
  const lost = () => x.transcript.at(-1)?.delivered === false;
  x.apply({ tick: 1, who: 'alice', act: 'send-ves' });
  if (cheat === 'withhold') {
    x.apply({ tick: 2, who: 'bob', act: 'send-ves' });
    x.apply({ tick: 3, who: 'alice', act: 'send-sig' });
    x.apply({ tick: 6, who: 'alice', act: 'resolve' });
    if (lost()) x.apply({ tick: world.deadline + 1, who: 'alice', act: 'resolve' });
  } else {
    x.apply({ tick: 2, who: 'bob', act: 'resolve', deposit: 'junk' });
    x.apply({ tick: 5, who: 'alice', act: 'abort' });
    if (lost()) x.apply({ tick: world.deadline + 1, who: 'alice', act: 'abort' });
  }
  return x.result();
}
