import { evidenceRetired } from './dom';
import { snapshot } from './fmt';

/**
 * A Run button wired to an output region. The result is computed from the controls' values at
 * Run; changing any control afterwards retires it (the page says so), while re-selecting the
 * value the result was computed from does not (the no-op guard).
 */
export function wireRun(opts: {
  run: HTMLButtonElement;
  out: HTMLElement;
  inputs: (HTMLInputElement | HTMLSelectElement)[];
  retired: string;
  render: () => void;
}): () => void {
  let shown: string | null = null;
  let busy = false;
  const go = (): void => {
    if (busy) return;
    busy = true;
    opts.out.setAttribute('aria-busy', 'true');
    opts.run.setAttribute('disabled', '');
    const at = snapshot(...opts.inputs);
    // Let the busy state paint before the (synchronous) cryptography runs.
    window.setTimeout(() => {
      try {
        opts.render();
        shown = at;
      } finally {
        busy = false;
        opts.out.removeAttribute('aria-busy');
        opts.run.removeAttribute('disabled');
      }
    }, 20);
  };
  opts.run.addEventListener('click', go);
  for (const input of opts.inputs) {
    input.addEventListener('change', () => {
      if (shown === null || snapshot(...opts.inputs) === shown) return;
      shown = null;
      opts.out.replaceChildren(evidenceRetired(opts.retired));
    });
  }
  return go;
}
