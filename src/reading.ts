import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const EGL = '10.1007/978-1-4757-0602-4_19';
const ASW = '10.1109/49.839935';
const BGLS = '10.1007/3-540-39200-9_26';
const GJM = '10.1007/3-540-48405-1_29';
const RFC8032 = '10.17487/RFC8032';
const RFC9380 = '10.17487/RFC9380';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [EGL]: 'Even, Goldreich and Lempel (CRYPTO ’82)',
  [ASW]: 'Asokan, Shoup and Waidner (IEEE JSAC 2000)',
  [BGLS]: 'Boneh, Gentry, Lynn and Shacham (EUROCRYPT 2003)',
  [GJM]: 'Garay, Jakobsson and MacKenzie (CRYPTO ’99)',
  [RFC8032]: 'RFC 8032 (EdDSA)',
  [RFC9380]: 'RFC 9380 (hash-to-curve)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-naive': [
    { paper: EGL, why: 'Reports the result of Even and Yacobi: without the participation of a third party, no deterministic protocol can ensure that one party cannot obtain the other’s signature without yielding its own. The naive swap is the simplest case of it.' },
    { paper: RFC8032, why: 'The Ed25519 signatures the two parties swap. The lab signs and verifies with strict RFC 8032 verification and pins the section 7.1 test vectors.' },
  ],
  'panel-gradual': [
    { paper: EGL, why: 'Step 4 of the protocol releases the keys bit by bit, alternately; the analysis notes that a party who stops then is ahead by at most one bit per key. The paper adds oblivious transfer and many keys so that cheating is caught with high probability — the page uses one key and a commitment per bit instead. Those commitments bind each bit to a key but do not show it is the key that locks the signature, so on the page the one-bit bound is conditional on a consistent lock.' },
    { paper: RFC8032, why: 'Each locked item is an Ed25519 signature; once a search finds the key, the decrypted signature is checked with real Ed25519 verification.' },
  ],
  'panel-optimistic': [
    { paper: ASW, why: 'Optimistic fair exchange: a third party needed only when a player crashes or cheats, with abort and resolve sub-protocols and a TTP that keeps state. An abort blocks later resolves; a resolve turns a later abort into a hand-over of the deposited signature.' },
    { paper: BGLS, why: 'The verifiably encrypted signature used as each escrow: an ElGamal encryption of a BLS signature under the adjudicator’s key, checked by one pairing equation, and opened only by the adjudicator after it checks the escrow is valid.' },
    { paper: GJM, why: 'Defines abuse-freeness: no party can prove to an outsider that it has the power to complete or abort the contract. A verifiably encrypted signature lets Bob do exactly that, so this protocol is not abuse-free.' },
    { paper: RFC9380, why: 'Hash-to-curve for BLS12-381 G1: how the contract becomes the curve point each BLS signature signs. The lab pins all five BLS12381G1_XMD:SHA-256_SSWU_RO_ vectors.' },
  ],
  'panel-ttp': [
    { paper: ASW, why: 'Explains why a time limit is dangerous: a party who needs the trusted third party and cannot reach it before the limit expires loses fairness. Their protocol instead assumes a player can eventually reach the TTP; this exhibit removes that assumption, and the TTP’s honesty.' },
    { paper: BGLS, why: 'The adjudicator can open any valid escrow. Nothing in the escrow limits to whom it hands the signature — which is how a colluding TTP serves Bob with every check passing.' },
  ],
  challenge: [
    { paper: EGL, why: 'The gradual exercises: a lead of one bit is the most a party who stops can get, so a cheater’s best is one guessed bit.' },
    { paper: ASW, why: 'The optimistic exercises: abort and resolve with an honest TTP leave Bob no way to keep Alice’s signature alone.' },
    { paper: BGLS, why: 'The escrows Alice and Bob exchange in the optimistic exercises, and the adjudication a colluding TTP misuses.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-naive': 'Who goes first?',
  'panel-gradual': 'Gradual release',
  'panel-optimistic': 'Optimistic exchange',
  'panel-ttp': 'When the TTP fails',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
