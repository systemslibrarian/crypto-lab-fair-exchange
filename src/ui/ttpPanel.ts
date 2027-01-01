import { COLLUDING, DEADLINE, makeWorld, OFFLINE, runCheat, type Cheat, type TtpBehaviour } from '../fx/optimistic';
import { checkList } from './checks';
import { control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { holdingsTable } from './fmt';
import { deviationNote, outcomeVerdict, runData, transcriptList } from './optimisticPanel';
import { wireRun } from './run';

export const NEGATIVE_CLAIM =
  'The optimistic protocol on this page is fair only if the TTP is honest and reachable before the deadline. When Alice cannot reach it in time, or it sides with Bob, every check passes and Bob ends with Alice’s signature while Alice has nothing.';

const BEHAVIOURS: Record<string, { label: string; b: TtpBehaviour }> = {
  honest: { label: 'Honest and reachable', b: { mode: 'honest' } },
  offline: { label: `Honest, but unreachable from tick 4 until after the deadline (tick ${DEADLINE})`, b: OFFLINE },
  colluding: { label: 'Colluding with Bob', b: COLLUDING },
};

export function renderTtpPanel(root: HTMLElement): void {
  const ttp = select('tp-ttp', Object.entries(BEHAVIOURS).map(([k, v]) => [k, v.label] as [string, string]), 'offline');
  const cheat = select('tp-cheat', [['withhold', 'keeps σ_A and never sends σ_B'], ['junk-deposit', 'goes straight to the TTP with a junk deposit']], 'withhold');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'tp-run' }, 'Run the exchange');
  const out = h('div', { id: 'tp-out', 'aria-live': 'polite' });
  const preset = (t: string, c: Cheat) => (): void => {
    ttp.value = t;
    cheat.value = c;
    ttp.dispatchEvent(new Event('change'));
    run.click();
  };

  const render = (): void => {
    const r = runCheat(cheat.value as Cheat, BEHAVIOURS[ttp.value].b, makeWorld());
    const allGreen = r.checks.every((c) => c.ok && c.enforced);
    const state = r.outcome === 'both-hold' || r.outcome === 'neither-holds' ? 'fair' : r.outcome === 'recoverable' ? 'recoverable' : allGreen ? 'all-checks-passed-unfair' : 'check-failed';
    out.replaceChildren(
      deviationNote('tp-deviating', r),
      transcriptList('tp-transcript', r.transcript),
      h('h3', {}, 'Every check any party made'),
      checkList('tp-checks', r.checks, 'Every check any party made'),
      holdingsTable('tp-holdings', [
        { who: 'Alice', what: 'Bob’s BLS signature on the contract', holds: r.aliceHasBobs },
        { who: 'Bob', what: 'Alice’s BLS signature on the contract', holds: r.bobHasAlices },
      ]),
      state === 'fair'
        ? verdict('pass', r.aliceHasBobs ? 'FAIR — the TTP did its job: both hold the other’s signature.' : 'FAIR — neither holds the other’s signature: the cheat got Bob nothing.')
        : state === 'recoverable'
          ? outcomeVerdict(r)
          : state === 'all-checks-passed-unfair'
            ? verdict('alarm', 'EVERY CHECK PASSED — AND ONLY BOB HOLDS A SIGNATURE.')
            : verdict('fail', 'UNFAIR — and a check failed: Alice’s own record contradicts what the TTP told her, so she has evidence against it.'),
      state === 'all-checks-passed-unfair'
        ? h('div', { class: 'negative-claim', 'data-claim': 'negative' },
          h('p', { class: 'negative-claim-title' }, 'What the optimistic protocol does NOT guarantee'),
          h('p', {}, NEGATIVE_CLAIM),
          h('p', {}, ttp.value === 'offline'
            ? 'No message was forged and no check failed: the TTP’s refusal is correctly signed and true — the record really is closed. Asokan, Shoup and Waidner warn of exactly this: with a time limit, a party who needs the TTP and cannot reach it in time loses fairness.'
            : 'The TTP checked Alice’s escrow — a real, passing check — and used its power to extract her signature for Bob without taking his. Alice’s abort token is correctly signed. Nothing Alice can verify shows what happened.'))
        : '',
      rawData('tp-raw', 'This exchange as data', runData(r)),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', state);
  };

  const go = wireRun({ run, out, inputs: [ttp, cheat], retired: 'The settings changed, so the exchange above was retired. Press “Run the exchange” to run it again.', render });
  root.replaceChildren(
    panelIntro(
      'When the TTP fails',
      'The optimistic protocol moved the problem rather than removing it: fairness now rests on the trusted third party. Here Bob cheats, and you choose how the TTP behaves. Every escrow, every signature and every statement is checked, exactly as in exhibit 03.',
    ),
    h('div', { class: 'fixture-row' },
      h('button', { type: 'button', class: 'btn btn-ghost', id: 'tp-fixture-offline', onclick: preset('offline', 'withhold') }, 'Fixture (a): TTP unreachable past the deadline'),
      h('button', { type: 'button', class: 'btn btn-ghost', id: 'tp-fixture-colluding', onclick: preset('colluding', 'junk-deposit') }, 'Fixture (b): TTP colluding with Bob'),
    ),
    h('div', { class: 'controls' },
      control('tp-ttp', 'The TTP', selectWrap(ttp)),
      control('tp-cheat', 'Bob', selectWrap(cheat), 'Alice is honest: she resolves if she sent σ_A and got nothing back, aborts if she never received VES_B, and retries once, after the deadline, a request that did not get through.'),
    ),
    h('div', { class: 'action-row' }, run),
    out,
    threatModel({
      attacker: 'Bob — and, in fixture (b), the TTP with him; in fixture (a), the network between Alice and the TTP.',
      access: 'The protocol’s messages and the TTP’s services.',
      trusted: 'Still assumed: authentic keys, authenticated channels and durable TTP records (exhibit 03 lists them). This exhibit removes only the TTP’s honesty, or its availability before the deadline.',
      success: 'Bob holds Alice’s signature while Alice holds nothing, with every check green.',
      notShown: 'A remedy. Known ones live outside this protocol: TTPs whose cheating can be proven (ASW’s accountable contract signing), several TTPs with threshold adjudication, long dispute windows with guaranteed service.',
    }),
  );
  go();
}
