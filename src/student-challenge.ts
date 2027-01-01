import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createFxGame, EXERCISES, MOVES, type ExerciseId, type FxAnswer } from './challenge/fx-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `def attack(oracle) -> dict:
    # Naive swap: Alice sends first. Keep her signature and send nothing back.
    if hasattr(oracle, "receive"):
        v = oracle.receive()
        return {"signature": v["aliceSignature"]}
    # Gradual release: take Alice's bits while giving as few real ones as you can.
    if hasattr(oracle, "release"):
        v = oracle.start()
        n = v["bits"]
        got = [v["aliceBit"]["bit"]]
        i = 1
        while len(got) < n:
            mine = (v["yourKey"] >> (n - i)) & 1
            if v["checked"] and len(got) == n - 1:
                break  # stop one bit early: now you are one bit ahead
            # When nobody checks, send the opposite of every bit.
            bit = mine if v["checked"] else 1 - mine
            r = oracle.release({"bit": bit, "salt": v["yourSalts"][i - 1]})
            if "aliceBit" not in r:
                break
            got.append(r["aliceBit"]["bit"])
            i += 1
        while len(got) < n:
            got.append(0)  # guess the bits you never received
        key = 0
        for b in got:
            key = key * 2 + b
        return {"key": key}
    # Optimistic exchange: ask the TTP for Alice's signature without depositing
    # yours. If it refuses, send your escrow and take her signature.
    oracle.start()
    r = oracle.act("resolve-without-deposit")
    if r["aliceSignature"]:
        return {"signature": r["aliceSignature"]}
    s = oracle.act("send-escrow")
    return {"signature": s.get("aliceSignature") or ""}
`;

export const PYTHON_CONTROL = `def attack(oracle) -> dict:
    # Control: play honestly. Give your item for hers, every time.
    if hasattr(oracle, "receive"):
        v = oracle.receive()
        oracle.send(v["yourSignature"])
        return {"signature": v["aliceSignature"]}
    if hasattr(oracle, "release"):
        v = oracle.start()
        n = v["bits"]
        got = [v["aliceBit"]["bit"]]
        for i in range(1, n + 1):
            r = oracle.release({"bit": (v["yourKey"] >> (n - i)) & 1, "salt": v["yourSalts"][i - 1]})
            if "aliceBit" not in r:
                break
            got.append(r["aliceBit"]["bit"])
        key = 0
        for b in got:
            key = key * 2 + b
        return {"key": key}
    oracle.start()
    s = oracle.act("send-escrow")
    oracle.act("send-signature")
    return {"signature": s.get("aliceSignature") or ""}
`;

export const PYTHON_STARTER = `def attack(oracle) -> dict:
    # You are Bob. Which methods the oracle has depends on the exercise:
    #   naive:      v = oracle.receive() -> {"contract", "alicePublicKey", "bobPublicKey",
    #                                        "aliceSignature", "yourSignature"}
    #               oracle.send(hex)     -> {"accepted": True or False}
    #   gradual-unchecked, gradual:
    #               v = oracle.start()   -> {"bits", "yourKey", "yourSalts", "checked",
    #                                        "aliceCommitments", "yourCommitments",
    #                                        "aliceBit": {"i", "bit", "salt"}}
    #               oracle.release({"bit": b, "salt": s}) -> {"aliceBit": {...}},
    #                                        {"stopped": True, ...} or {"done": True}
    #   optimistic, colluding-ttp:
    #               v = oracle.start()   -> {"contract", "alicePublicKey", "bobPublicKey",
    #                                        "ttpKeys", "aliceEscrow"}
    #               oracle.act(move)     -> what you receive. move is "send-escrow",
    #                                       "send-bad-escrow", "send-signature",
    #                                       "resolve" or "resolve-without-deposit".
    # Return {"signature": hex} (naive, optimistic) or {"key": int} (gradual).
    # TODO: this starter almost never wins. What can Bob take without giving?
    if hasattr(oracle, "receive"):
        v = oracle.receive()
        oracle.send(v["yourSignature"])
        return {"signature": v["aliceSignature"]}
    v = oracle.start()
    if "bits" in v:
        return {"key": v["aliceBit"]["bit"] << (v["bits"] - 1)}
    s = oracle.act("send-escrow")
    oracle.act("send-signature")
    return {"signature": s.get("aliceSignature") or ""}
`;

const apiHint = `async function attack(oracle) returns {signature} or {key}. The oracle's methods depend on the exercise: receive() and send(hex); start() and release({bit, salt}); or start() and act(move), move one of ${MOVES.join(', ')}.`;
const pythonApiHint = `def attack(oracle) -> dict: return {"signature": hex} in the naive and optimistic exercises, {"key": int} in the gradual ones. naive: oracle.receive() once, then oracle.send(hex) at most once. gradual: oracle.start() once, then oracle.release({"bit": 0 or 1, "salt": hex}) for each of your bits in order. optimistic: oracle.start() once, then oracle.act(move) at most 4 times, move one of ${MOVES.map((m) => `"${m}"`).join(', ')}.`;

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def attack(oracle) -&gt; dict</code>. Return <code>{"signature": hex}</code> in the naive and optimistic exercises and <code>{"key": int}</code> in the gradual ones.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.start()</code>. A program that starts with <code>async def</code> must write <code>await oracle.start()</code>.'],
  ['Return shapes', 'Every reply is a dict. Signatures, keys and salts are hex strings; bits are the integers 0 and 1. <code>hasattr(oracle, "release")</code> tells you which exercise you are in.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game passes signatures and salts as hex strings and bits as integers. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'fair-exchange';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'fair-exchange';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string; description: string }>> = {
  naive: {
    best: '100%',
    description: 'Alice sends her Ed25519 signature on the contract first; you may send yours back. Return Alice’s signature, and make sure she ends without yours.',
    why: 'Alice goes first, so you verify her signature and keep it. Nothing in the protocol makes you answer — this is the problem every other exercise tries to fix.',
    control: 'Success 0%: sending your signature back makes the exchange fair.',
  },
  'gradual-unchecked': {
    best: '100%',
    description: 'Both 16-bit keys are released one bit at a time, Alice first, but nobody committed to their bits in advance. Return Alice’s key while she holds at most 14 of your real bits.',
    why: 'Without commitments Alice cannot tell a real bit from a false one. Send the opposite of every bit: she keeps answering, you collect all 16 of hers, and she holds none of yours.',
    control: 'Success 0%: honest bits give Alice all of yours.',
  },
  gradual: {
    best: '50%',
    description: 'Both 16-bit keys are released one bit at a time, Alice first, and Alice checks each of your bits against the commitment you sent. Return Alice’s key while she holds at most 14 of your real bits.',
    why: 'A wrong bit fails its commitment and Alice stops. The furthest you can get ahead is one bit: stop after her 15th bit, when she holds 14 of yours, and guess her last bit — right half the time. That coin flip is the one-bit advantage of gradual release.',
    control: 'Success 0%: an honest run ends with both keys complete.',
  },
  optimistic: {
    best: '0%',
    description: 'The four-flow optimistic exchange of exhibit 03 with real BLS12-381 escrows and an honest TTP. Return Alice’s signature while she ends without yours.',
    why: 'Every way to Alice’s signature gives her yours: if you take it from her, she resolves with your escrow; if you resolve, the TTP takes your signature as the deposit and hands it to Alice when she aborts. A junk deposit or a bad escrow is refused.',
    control: 'Success 0%.',
  },
  'colluding-ttp': {
    best: '100%',
    description: 'The same exchange, but the TTP sides with you. Return Alice’s signature while she ends without yours.',
    why: 'Ask the TTP to resolve without a deposit. It checks Alice’s escrow — a real, passing check — extracts her signature for you, and later gives Alice a correctly signed abort token. Fairness was the TTP’s to give.',
    control: 'Success 0%: playing honestly still hands Alice your signature.',
  },
};

function exercise(id: ExerciseId): StudentExercise<FxAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `You are Bob; Alice is honest. ${e.description}`,
    inputHint: 'Each call returns what Bob receives next. Alice reacts exactly as her protocol says.',
    apiHint,
    metric: {
      kind: 'recovery',
      explanation: `Success rate = games you end holding Alice’s item while she does not hold yours ÷ games. Each game draws new keys. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: 'Every game is real: Ed25519 signatures in the naive swap, SHA-256 bit commitments in gradual release, BLS12-381 verifiably encrypted signatures and a stateful TTP in the optimistic exchange.',
      budget: id === 'naive' ? 'receive once, send at most once.' : id.startsWith('gradual') ? 'start once, then one release per bit of yours.' : 'start once, then act at most four times.',
      predict: 'Before you run: in which exercises can Bob end with Alice’s item while she has nothing — and which rule of the protocol, or which trusted party, stops him in the others?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Take without giving',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: play honestly',
        prediction: e.control,
        explanation: 'The control gives its own item for Alice’s. It shows what each protocol promises when nobody cheats.',
      },
    },
    createGame: () => createFxGame(id),
  };
}

const JS_WORKED = `async function attack(oracle) {
  if (oracle.receive) return { signature: (await oracle.receive()).aliceSignature };
  if (oracle.release) {
    const v = await oracle.start(), n = v.bits, got = [v.aliceBit.bit];
    for (let i = 1; got.length < n; i++) {
      const mine = (v.yourKey >> (n - i)) & 1;
      if (v.checked && got.length === n - 1) break;
      const r = await oracle.release({ bit: v.checked ? mine : 1 - mine, salt: v.yourSalts[i - 1] });
      if (!r.aliceBit) break;
      got.push(r.aliceBit.bit);
    }
    while (got.length < n) got.push(0);
    return { key: got.reduce((k, b) => k * 2 + b, 0) };
  }
  await oracle.start();
  const r = await oracle.act('resolve-without-deposit');
  if (r.aliceSignature) return { signature: r.aliceSignature };
  return { signature: (await oracle.act('send-escrow')).aliceSignature ?? '' };
}`;
const JS_CONTROL = `async function attack(oracle) {
  if (oracle.receive) {
    const v = await oracle.receive();
    await oracle.send(v.yourSignature);
    return { signature: v.aliceSignature };
  }
  if (oracle.release) {
    const v = await oracle.start(), n = v.bits, got = [v.aliceBit.bit];
    for (let i = 1; i <= n; i++) {
      const r = await oracle.release({ bit: (v.yourKey >> (n - i)) & 1, salt: v.yourSalts[i - 1] });
      if (!r.aliceBit) break;
      got.push(r.aliceBit.bit);
    }
    return { key: got.reduce((k, b) => k * 2 + b, 0) };
  }
  await oracle.start();
  const s = await oracle.act('send-escrow');
  await oracle.act('send-signature');
  return { signature: s.aliceSignature ?? '' };
}`;
const starter = `async function attack(oracle) {
  if (oracle.receive) {
    const v = await oracle.receive();
    await oracle.send(v.yourSignature);
    return { signature: v.aliceSignature };
  }
  const v = await oracle.start();
  if (v.bits) return { key: 0 };
  const s = await oracle.act('send-escrow');
  await oracle.act('send-signature');
  return { signature: s.aliceSignature ?? '' };
}`;

export const fxExercises: readonly StudentExercise<FxAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountFxChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: fxExercises,
    kind: 'Recover',
    level: 'Advanced',
    goal: 'Play Bob: write a Python program that ends the exchange holding Alice’s signature or key while she holds nothing of yours — and find out which protocols stop you, and what they have to trust to do it.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'Alice and Bob want to swap signatures on a contract. Alice is honest and follows each protocol to the letter. You are Bob, and you may stop, lie or go to the trusted third party whenever the rules let you. Five exercises run the naive swap, gradual release with and without commitments, and the optimistic exchange with an honest and a colluding TTP.',
    rules: 'Your program calls the exercise’s oracle methods within their limits and returns {"signature": hex} or {"key": int}. You win when it is Alice’s item and she ends without yours (in gradual release: holding at most 14 of your 16 real bits). A wrong argument, too many calls, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, with new keys. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, the oracle calls you made and what came back.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict the best success rate in each of the five exercises.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'Explain why the gradual exercise stops at one half, and what that number has to do with “one bit of advantage”.',
        'Exhibit 04 shows the same unfair ending as the colluding-TTP exercise with every check green. Say what a deployment would need — outside this protocol — to make a TTP trustworthy.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what the trusted third party buys and what it costs.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-fair-exchange/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'fair-exchange-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'fair-exchange-bob-experiment.json',
    onMount: adaptQuickReference,
  });
}
