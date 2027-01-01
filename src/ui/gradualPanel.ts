import { hexOf } from '../fx/bytes';
import { bitOf, GR_BITS, runGradual, SEARCH_CAP, type GradualRun, type Search } from '../fx/gradual';
import { checkList } from './checks';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { holdingsTable } from './fmt';
import { wireRun } from './run';

/** One row of key cells: each bit received, in place; a false bit is marked, not only coloured. */
function bitRow(id: string, title: string, received: readonly number[], realKey: number, n: number): HTMLElement {
  const cells = Array.from({ length: n }, (_, j) => {
    if (j >= received.length) return h('li', { class: 'bitcell bitcell-missing', 'data-bit': 'missing' }, h('span', { 'aria-hidden': 'true' }, '·'), h('span', { class: 'sr-caption' }, `bit ${j + 1} not received`));
    const b = received[j];
    const right = b === bitOf(realKey, j + 1, n);
    return h('li', { class: `bitcell ${right ? 'bitcell-ok' : 'bitcell-false'}`, 'data-bit': String(b), 'data-true': String(right) },
      h('span', {}, String(b)), right ? '' : h('span', { class: 'bitcell-flag', 'aria-hidden': 'true' }, '✕'),
      h('span', { class: 'sr-caption' }, right ? '' : ' (false bit)'));
  });
  return h('figure', { class: 'bitrow' },
    h('figcaption', {}, title, ': ', h('strong', { 'data-field': `${id}-count` }, String(received.length)), ` of ${n} bits`),
    h('ol', { class: 'bitcells', id, role: 'list', 'aria-label': title }, ...cells));
}

function searchLine(who: string, of: string, s: Search): HTMLElement {
  const worst = `2^${s.missing} = ${s.worstCase.toLocaleString('en-US')}`;
  if (!s.ran) return h('p', { 'data-search': who.toLowerCase() }, `${who} is missing ${s.missing} bits of ${of} key: the search space is ${worst} candidates — more than this page runs (2^${SEARCH_CAP}), so it is counted, not run.`);
  return h('p', { 'data-search': who.toLowerCase() },
    `${who} is missing ${s.missing} bits of ${of} key: ${worst} candidates in the worst case. The page ran the search: `,
    h('strong', {}, `${s.tried.toLocaleString('en-US')} tried`), s.found === null ? ' — no candidate matched the check tag, so the bits received were wrong.' : `, key found, and the decrypted signature ${s.holds ? 'verifies' : 'does not verify'} under real Ed25519.`);
}

export function renderGradualPanel(root: HTMLElement): void {
  const stop = select('gr-stop', [
    ...Array.from({ length: GR_BITS }, (_, k) => [String(k + 1), `after ${k + 1} of Alice’s bits`] as [string, string]),
    ['never', 'never — Bob completes honestly'],
  ], '14');
  const committed = h('input', { id: 'gr-committed', type: 'checkbox', checked: true }) as HTMLInputElement;
  const lies = h('input', { id: 'gr-lies', type: 'checkbox' }) as HTMLInputElement;
  const mismatched = h('input', { id: 'gr-mismatched', type: 'checkbox' }) as HTMLInputElement;
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'gr-run' }, 'Release the bits');
  const out = h('div', { id: 'gr-out', 'aria-live': 'polite' });

  const render = (): void => {
    const r: GradualRun = runGradual({ stopAfter: stop.value === 'never' ? null : Number(stop.value), committed: committed.checked, bobLies: lies.checked, bobMismatched: mismatched.checked });
    const bothHold = r.bobSearch.holds && r.aliceSearch.holds;
    const fooled = r.aliceTrueBits < r.aliceReceived.length;
    const checksGreen = r.checks.every((c) => c.ok);
    // Review F3: the search found the key the tag names, and what it opened is not Bob's signature.
    const unlinked = r.aliceSearch.ran && r.aliceSearch.found !== null && !r.aliceSearch.holds;
    const state = r.lead === 0 && bothHold ? 'even' : unlinked ? 'unlinked' : r.lead <= 1 ? 'one-bit' : 'unfair';
    out.replaceChildren(
      h('div', { class: 'bitrows' },
        bitRow('gr-bob-has', 'Bob holds of Alice’s key', r.bobReceived, r.aliceLock.key, r.n),
        bitRow('gr-alice-has', 'Alice holds of Bob’s key', r.aliceReceived, r.bobLock.key, r.n),
      ),
      r.aliceStoppedOnBadBit ? h('p', { class: 'callout callout-info', id: 'gr-stopped' }, 'Bob’s bit did not match his commitment, so Alice stopped at once — before sending anything more.') : '',
      searchLine('Bob', 'Alice’s', r.bobSearch),
      searchLine('Alice', 'Bob’s', r.aliceSearch),
      h('p', {}, 'Bob’s lead: ', h('strong', { 'data-field': 'lead' }, `${r.lead} bit${r.lead === 1 ? '' : 's'}`),
        r.bobSearch.ran && r.aliceSearch.ran && !fooled ? ` — Alice’s worst-case search is ${r.aliceSearch.worstCase / r.bobSearch.worstCase}× Bob’s.` : '.'),
      holdingsTable('gr-holdings', [
        { who: 'Alice', what: r.aliceSearch.ran ? 'Bob’s signature, after her search' : 'Bob’s signature (search not run here)', holds: r.aliceSearch.holds },
        { who: 'Bob', what: r.bobSearch.ran ? 'Alice’s signature, after his search' : 'Alice’s signature (search not run here)', holds: r.bobSearch.holds },
      ]),
      state === 'even'
        ? verdict('pass', 'EVEN — both keys were released in full; each side decrypted and verified the other’s signature.')
        : state === 'unlinked'
          ? verdict('alarm', `${checksGreen ? 'EVERY COMMITMENT CHECK PASSED' : 'THE SEARCH FOUND THE KEY'} — AND ALICE STILL CANNOT OPEN BOB’S SIGNATURE: the key his bits and check tag name does not unlock it.`)
          : state === 'one-bit'
            ? verdict('pass', `AT MOST ONE BIT AHEAD — ${r.lead === 1 ? 'Bob stopped first, so his remaining search is exactly half of Alice’s' : 'neither side is ahead'}. Stopping early gains at most one bit — provided Bob’s lock matches his commitments, the commitments are binding and both sides search equally fast.`)
            : verdict('alarm', `UNFAIR — Bob is ${r.lead} bits ahead: Alice accepted ${fooled ? 'bits that were false' : 'what she could not check'}, and her search from them ${r.aliceSearch.ran ? 'finds nothing' : 'cannot succeed'}.`),
      state === 'unlinked' || state === 'one-bit'
        ? h('p', { class: 'callout callout-caveat', id: 'gr-conditional', 'data-linked': String(r.bobLockLinked) },
          h('strong', {}, 'The one-bit lead is conditional. '),
          'A commitment binds each bit Bob releases to the key he committed to. Nothing here checks that this key is the one his signature is locked under — an honest party makes the lock, tag and commitments together; a cheating one need not. ',
          state === 'unlinked'
            ? 'In this run they are not linked: every bit matched, the search found the committed key, and the bytes it opened are not a signature. Alice learns this only at the end, after releasing her bits.'
            : r.aliceSearch.ran ? 'In this run Alice’s search opened Bob’s real signature, so his lock was linked.' : 'In this run Alice’s search was not run, so the page cannot say whether his lock was linked.')
        : '',
      h('details', { class: 'disclosure' }, h('summary', {}, 'Every commitment check'), checkList('gr-checks', r.checks, 'Commitment checks, in order')),
      rawData('gr-raw', 'This release as data', {
        n: r.n, aliceKey: r.aliceLock.key, bobKey: r.bobLock.key, bobReceived: r.bobReceived, aliceReceived: r.aliceReceived,
        aliceTrueBits: r.aliceTrueBits, lead: r.lead, committed: committed.checked, bobLies: lies.checked, bobMismatched: mismatched.checked,
        bobCommittedKey: r.bobLock.committedKey, bobLockLinked: r.bobLockLinked,
        aliceTag: hexOf(r.aliceLock.tag), bobTag: hexOf(r.bobLock.tag),
        aliceCiphertext: hexOf(r.aliceLock.ciphertext), bobCiphertext: hexOf(r.bobLock.ciphertext),
        contract: hexOf(r.parties.contract), alicePublicKey: hexOf(r.parties.alice.publicKey), bobPublicKey: hexOf(r.parties.bob.publicKey),
        bobSearch: r.bobSearch, aliceSearch: r.aliceSearch,
      }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', state);
  };

  const go = wireRun({ run, out, inputs: [stop, committed, lies, mismatched], retired: 'The settings changed, so the release above was retired. Press “Release the bits” to run it again.', render });
  root.replaceChildren(
    panelIntro(
      'Gradual release',
      'If the last message is the dangerous one, make every message small. Each party locks its signature with a secret key and sends the locked signature first. Then they reveal their keys one bit at a time, taking turns. Whoever stops early is ahead by one bit at most — if each lock really is under the key being released, and both sides search equally fast — and one bit of a key is only a factor of two in the work of guessing the rest.',
      `Here each Ed25519 signature is locked under a ${GR_BITS}-bit key (XOR with a SHA-512 key stream); a public SHA-256 check tag tells a correct guess from a wrong one, and each party commits to every bit of its key in advance. Alice releases first. Choose when Bob stops.`,
    ),
    h('div', { class: 'controls' },
      control('gr-stop', 'Bob stops', selectWrap(stop), 'Stopping after k of Alice’s bits means Bob has sent k − 1 of his.'),
      h('div', { class: 'check-control' }, committed, h('label', { for: 'gr-committed' }, 'Alice checks each of Bob’s bits against his commitment')),
      h('div', { class: 'check-control' }, lies, h('label', { for: 'gr-lies' }, 'Bob sends the opposite of every bit')),
      h('div', { class: 'check-control' }, mismatched, h('label', { for: 'gr-mismatched' }, 'Bob locks his signature under a different key from the one he commits to')),
    ),
    h('div', { class: 'fixture-row' },
      h('button', { type: 'button', class: 'btn btn-ghost', id: 'gr-fixture-mismatched', onclick: () => {
        stop.value = 'never';
        committed.checked = true;
        lies.checked = false;
        mismatched.checked = true;
        stop.dispatchEvent(new Event('change'));
        run.click();
      } }, 'Fixture: a lock that does not match its commitments'),
    ),
    h('div', { class: 'action-row' }, run),
    out,
    note('caveat', `A teaching size. ${GR_BITS}-bit keys can be searched outright — a laptop tries all 2^${GR_BITS} in seconds — which is what lets this page run the searches; gradual release is meant for keys far too long to search. Even, Goldreich and Lempel use many keys and oblivious transfer so a cheater is caught with high probability, and they check released bits against the keys obtained that way; this page replaces that with one key per party and a salted commitment to each bit, and does not prove that a locked signature is well formed (exhibit 03’s escrows do).`),
    threatModel({
      attacker: 'Bob, who may stop at any moment or send false bits.',
      access: 'Alice’s locked signature, her check tag and her bit commitments; her bits as she releases them.',
      trusted: 'SHA-256 commitments (binding); that each lock is under the key its commitments name — assumed, not checked (see the fixture); and equal computing power on both sides — EGL assume the cost of computation is about the same for both parties.',
      success: 'Ending more than one bit ahead of Alice — or ending with her signature while she holds a key that opens nothing.',
      notShown: 'Fairness in time: a lead of one bit is still a lead, and a party with more computing power is further ahead than the bit count says.',
    }),
  );
  go();
}
