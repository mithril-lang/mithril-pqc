// Cross-language interop driver (see interop/README.md).
//   node scripts/interop.mjs seal <dir>   -> writes <dir>/ts.json with fresh envelopes
//   node scripts/interop.mjs open <dir>   -> opens every <dir>/*.json, exits 1 on any failure
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import * as m from '../dist/index.js';

const V = JSON.parse(readFileSync(new URL('../../vectors/v1.json', import.meta.url), 'utf8'));
const key = V.vectors[1];
const [cmd, dir] = process.argv.slice(2);
const te = new TextEncoder();

if (cmd === 'seal') {
  const msgs = ['', 'a', 'interop from ts', 'x'.repeat(1000), '鍵 🔑'];
  const out = msgs.map((s, i) => {
    const pt = te.encode(s);
    const aad = te.encode(i % 2 ? `aad-${i}` : '');
    return {
      plaintext: m.toHex(pt),
      aad: m.toHex(aad),
      envelope: m.toHex(m.seal(pt, aad, m.fromHex(key.public_key))),
      envelope_json: m.sealJson(pt, aad, m.fromHex(key.public_key)),
    };
  });
  writeFileSync(join(dir, 'ts.json'), JSON.stringify({ lang: 'ts', public_key_fingerprint: key.fingerprint, messages: out }, null, 1));
  console.log(`ts: sealed ${out.length} messages`);
} else if (cmd === 'open') {
  let fail = 0;
  for (const f of readdirSync(dir).filter((f) => f.endsWith('.json')).sort()) {
    const doc = JSON.parse(readFileSync(join(dir, f), 'utf8'));
    let ok = 0;
    for (const msg of doc.messages) {
      try {
        const a = m.toHex(m.open(m.fromHex(msg.envelope), m.fromHex(msg.aad), m.fromHex(key.secret_key)));
        const b = m.toHex(m.openJson(msg.envelope_json, m.fromHex(msg.aad), m.fromHex(key.secret_key)));
        if (a === msg.plaintext && b === msg.plaintext) ok++;
        else fail++;
      } catch (e) {
        fail++;
        console.error(`ts: ${f}: ${e.message}`);
      }
    }
    console.log(`ts opened ${doc.lang}: ${ok}/${doc.messages.length}`);
  }
  process.exit(fail ? 1 : 0);
} else {
  console.error('usage: interop.mjs seal|open <dir>');
  process.exit(2);
}
