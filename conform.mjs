// Second implementation of SPEC.md sections 1, 2 and 6 (roots only), in JavaScript.
import { createHash } from "node:crypto";
const H = b => createHash("sha256").update(b).digest();
const uint = (n, size) => { const b = Buffer.alloc(size); b.writeUIntBE(n, 0, size); return b; };
const node = (level, es) => Buffer.concat([uint(level, 1), uint(es.length, 4),
  ...es.flatMap(([k, v]) => [uint(k.length, 2), k, uint(v.length, 4), v])]);
export function root(entries) {
  entries.sort((a, b) => Buffer.compare(a[0], b[0]));
  if (!entries.length) return H(node(0, []));
  for (let level = 0; ; level++) {
    const up = []; let chunk = [];
    const close = () => { up.push([chunk.at(-1)[0], H(node(level, chunk))]); chunk = []; };
    for (const e of entries) {
      chunk.push(e);
      if (chunk.length === 256 || ((level === 0 || chunk.length >= 2) &&
          H(Buffer.concat([uint(level, 1), e[0]]))[0] < 8)) close();
    }
    if (chunk.length) close();
    if (up.length === 1) return up[0][1];
    entries = up;
  }
}
// stdin: one case per line, "hexkey:hexvalue,..." ; stdout: one root per line
let input = ""; for await (const c of process.stdin) input += c;
for (const line of input.split("\n").slice(0, -1))
  console.log(root(line ? line.split(",").map(p => p.split(":").map(x => Buffer.from(x, "hex"))) : []).toString("hex"));
