// A checkpoint (c2sp.org/tlog-checkpoint, a signed note), parsed for viewing:
// its fields, and what each signature line holds.
import { uint } from './bytes.js';
import { parseCheckpoint } from './tlog.js';

// A pasted note may have lost its final newline or gained CRs; neither can
// be part of a valid note, so both are put right before parsing.
export function normalizeNote(s) {
  s = s.replace(/\r\n?/g, '\n').replace(/^\s+/, '');
  return s.endsWith('\n') ? s : `${s}\n`;
}

// What a signature is, from its length after the 4-byte key ID: signed-note
// Ed25519 (64), tlog-cosignature Ed25519 (8 + 64), or an MTC ML-DSA-44
// subtree cosignature (8 + 2420).
function signatureKind(n) {
  if (n === 64) return { kind: 'Ed25519 note signature', timed: false };
  if (n === 72) return { kind: 'Ed25519 cosignature', timed: true };
  if (n === 2428) return { kind: 'ML-DSA-44 subtree cosignature', timed: true };
  return { kind: `unknown type (${n} bytes after the key ID)`, timed: false };
}

// Parses a checkpoint's text. Returns { cp, text, sigs, junk }: cp as from
// parseCheckpoint; sigs, one per signature line,
// [{ name, id, kind, timestamp (seconds, or null if the type has none), signature }];
// junk, the lines after the blank line that are not signatures.
export function checkpointDoc(s) {
  const text = normalizeNote(s);
  const cp = parseCheckpoint(text);
  // In the same order as cp.sigs, so they line up with verifyCheckpoint's results.
  const sigs = cp.sigs.map(({ name, id, sig }) => {
    const { kind, timed } = signatureKind(sig.length);
    const timestamp = timed ? uint(sig, 0, 8) : null;
    return { name, id, kind, timestamp, signature: timed ? sig.subarray(8) : sig };
  });
  const junk = text.slice(text.indexOf('\n\n') + 2).split('\n').filter((l) => l && !/^— (\S+) (\S+)$/.test(l));
  return { cp, text, sigs, junk };
}
