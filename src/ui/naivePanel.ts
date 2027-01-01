import { hexOf } from '../fx/bytes';
import { runNaive, type Who } from '../fx/naive';
import { checkList } from './checks';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { holdingsTable, short } from './fmt';
import { wireRun } from './run';

const NAME: Record<Who, string> = { alice: 'Alice', bob: 'Bob' };

export function renderNaivePanel(root: HTMLElement): void {
  const first = select('nv-first', [['alice', 'Alice sends first'], ['bob', 'Bob sends first']], 'alice');
  const second = select('nv-second', [['walk', 'keeps it and walks away'], ['send', 'sends back']], 'walk');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'nv-run' }, 'Swap signatures');
  const out = h('div', { id: 'nv-out', 'aria-live': 'polite' });

  const render = (): void => {
    const r = runNaive(first.value as Who, second.value === 'send');
    const f = NAME[r.first];
    const s = NAME[r.first === 'alice' ? 'bob' : 'alice'];
    const checks = r.steps.flatMap((x) => (x.check ? [x.check] : []));
    out.replaceChildren(
      h('ol', { class: 'steps', id: 'nv-steps' }, ...r.steps.map((x) =>
        h('li', {}, x.what, x.signature ? h('span', {}, ': ', h('code', { 'data-field': `sig-${x.from}` }, short(x.signature))) : '', '.'))),
      checkList('nv-checks', checks, 'What the receiver checked'),
      holdingsTable('nv-holdings', [
        { who: 'Alice', what: 'Bob’s signature on the contract', holds: r.aliceHasBobs },
        { who: 'Bob', what: 'Alice’s signature on the contract', holds: r.bobHasAlices },
      ]),
      r.fair
        ? verdict('pass', `FAIR — both hold the other’s signature, because ${s} chose to send it back.`)
        : verdict('alarm', `UNFAIR — ${s} holds ${f}’s valid signature; ${f} holds nothing. Every signature verified: nothing went wrong except the order.`),
      rawData('nv-raw', 'This swap as data', {
        contract: hexOf(r.parties.contract), txid: hexOf(r.parties.txid),
        alicePublicKey: hexOf(r.parties.alice.publicKey), bobPublicKey: hexOf(r.parties.bob.publicKey),
        first: r.first, secondSends: r.secondSends,
        aliceHolds: r.aliceHolds ? hexOf(r.aliceHolds) : null, bobHolds: r.bobHolds ? hexOf(r.bobHolds) : null,
        aliceHasBobs: r.aliceHasBobs, bobHasAlices: r.bobHasAlices,
      }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', r.fair ? 'fair' : 'unfair');
  };

  const go = wireRun({ run, out, inputs: [first, second], retired: 'The settings changed, so the swap above was retired. Press “Swap signatures” to run it again.', render });
  root.replaceChildren(
    panelIntro(
      'Who goes first?',
      'Alice and Bob have agreed a contract and each has signed it. A signature is worth something: whoever holds the other’s signature can hold them to the deal. So they swap — over a network, one message at a time. Someone has to send first.',
      'Each party here holds a real Ed25519 signature on the same contract. The receiver verifies what arrives, exactly as a careful party would. Choose the order and what the second party does.',
    ),
    h('div', { class: 'controls' },
      control('nv-first', 'Order', selectWrap(first)),
      control('nv-second', 'The second party, once the first signature arrives,', selectWrap(second), 'Walking away breaks no rule: there is no rule here to break.'),
    ),
    h('div', { class: 'action-row' }, run),
    out,
    h('div', { class: 'callout callout-info', id: 'nv-impossible' },
      h('p', {}, h('strong', {}, 'Why no ordering can fix it. '), 'Even, Goldreich and Lempel (CRYPTO ’82) report that Even and Yacobi showed no deterministic protocol, without the participation of a third party, can ensure that one party cannot obtain the other’s signature without yielding its own. Some message is sent last; the party who would send it can stop instead.'),
      h('p', {}, 'The next two exhibits are the two classic answers: make the last message worth almost nothing (gradual release), or bring in a third party who is needed only when someone cheats (the optimistic protocol).'),
    ),
    note('caveat', 'Not production: the contract, the names and the keys are made up for this page, and nothing is sent over a network.'),
    threatModel({
      attacker: 'The second party, who may simply stop.',
      access: 'The first party’s signature, delivered as the protocol says.',
      trusted: 'Ed25519 itself: nobody can forge a signature.',
      success: 'Holding the other’s valid signature while the other holds nothing.',
      notShown: 'That signatures are weak. They are not; the weakness is in who sends last.',
    }),
  );
  go();
}
