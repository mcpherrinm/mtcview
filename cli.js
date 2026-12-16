#!/usr/bin/env bun
// Prints certificates as text, laid out like `openssl x509 -text`:
//   bun cli.js cert.pem [more.pem ...]     ("-" or no argument reads stdin)
// Each file is PEM (every CERTIFICATE block is printed) or one DER certificate.
import { readFileSync } from 'node:fs';
import { text } from './js/bytes.js';
import { pemBlocks } from './js/config.js';
import { parseCert } from './js/mtcert.js';
import { certText } from './js/text.js';

const args = process.argv.slice(2);
if (args.some((a) => a === '-h' || a === '--help')) {
  console.log('usage: bun cli.js [file.pem ...]\n\nPrints each certificate as text. Reads stdin if no file, or "-", is given.');
  process.exit(0);
}

let failed = false;
const fail = (msg) => { console.error(msg); failed = true; };

for (const path of args.length ? args : ['-']) {
  const name = path === '-' ? 'stdin' : path;
  let bytes;
  try {
    bytes = new Uint8Array(readFileSync(path === '-' ? 0 : path));
  } catch (e) {
    fail(`${name}: ${e.message}`);
    continue;
  }
  // DER starts with a SEQUENCE tag; anything else is taken as PEM.
  const ders = bytes[0] === 0x30 ? [bytes]
    : pemBlocks(text(bytes)).filter((b) => b.label === 'CERTIFICATE').map((b) => b.der);
  if (!ders.length) fail(`${name}: no certificate found`);
  ders.forEach((der, i) => {
    try {
      process.stdout.write(certText(parseCert(der)));
    } catch (e) {
      fail(`${name}: certificate ${i + 1}: ${e.message}`);
    }
  });
}
process.exitCode = failed ? 1 : 0;
