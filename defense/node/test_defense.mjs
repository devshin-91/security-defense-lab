// test_defense.mjs - 공통 코퍼스로 Node 구현을 검사한다.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { inspect } from "./defense.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const corpus = JSON.parse(readFileSync(join(here, "..", "..", "corpus", "defense_corpus.json"), "utf8"));

let failed = 0;
for (const c of corpus.cases) {
  const verdict = inspect(c.payload, c.context).verdict;
  if (verdict !== c.expect) {
    failed++;
    console.error(`FAIL ${c.id}: expected ${c.expect}, got ${verdict} (${JSON.stringify(c.payload.slice(0, 60))})`);
  }
}
assert.ok(corpus.cases.length >= 50);
if (failed > 0) {
  console.error(`${failed} / ${corpus.cases.length} cases failed`);
  process.exit(1);
}
console.log(`OK - ${corpus.cases.length} cases passed`);
