/** One check a party performed, with its result. `enforced` is false only for a check switched off on the page. */
export interface CheckRow {
  readonly key: string;
  readonly text: string;
  readonly ok: boolean;
  readonly enforced: boolean;
}

export const check = (key: string, text: string, ok: boolean, enforced = true): CheckRow => ({ key, text, ok, enforced });

/** The contract both parties sign. Fictional. */
export const CONTRACT_TEXT = 'Alice sells Bob the painting “Harbour at Dawn” for 4,000 credits, delivery by the deadline below.';
