// 불변성 시험: 의미를 보존하는 변형이 allow로 뒤집히면 실패.
// 입력은 네 언어가 공유하는 corpus/invariance_inputs.tsv.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { inspect } from "./defense.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const path = process.argv[2] ?? join(here, "..", "..", "corpus", "invariance_inputs.tsv");

function unescape(text) {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\\" && i + 1 < text.length) {
      const next = text[++i];
      out += { "\\": "\\", t: "\t", n: "\n", r: "\r" }[next] ?? "\\" + next;
    } else {
      out += text[i];
    }
  }
  return out;
}

const lines = readFileSync(path, "utf8").split(/\r?\n/).slice(1);
const failures = [];
let checked = 0;
for (const line of lines) {
  if (!line) continue;
  const first = line.indexOf("\t");
  const second = line.indexOf("\t", first + 1);
  const third = line.indexOf("\t", second + 1);
  const fid = line.slice(0, first);
  const context = line.slice(first + 1, second);
  const expect = line.slice(second + 1, third);
  const payload = unescape(line.slice(third + 1));
  const verdict = inspect(payload, context).verdict;
  checked++;
  if (expect !== "allow" && verdict === "allow") failures.push(`${fid}: ${expect} -> allow`);
  if (expect === "allow" && verdict !== "allow") failures.push(`${fid}: allow -> ${verdict}`);
}
if (checked < 300) {
  console.error(`too few inputs: ${checked}`);
  process.exit(1);
}
if (failures.length > 0) {
  console.error(failures.join("\n"));
  console.error(`${failures.length} / ${checked} invariance cases failed`);
  process.exit(1);
}
console.log(`OK - ${checked} invariance cases passed`);
