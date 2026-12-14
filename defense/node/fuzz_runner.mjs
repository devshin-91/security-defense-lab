// 차등 퍼징용 실행기: TSV 입력을 읽어 id<TAB>verdict 를 출력한다.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { inspect } from "./defense.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const path = process.argv[2] ?? join(here, "..", "..", "corpus", "fuzz_inputs.tsv");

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

const lines = readFileSync(path, "utf8").split(/\r?\n/);
for (const line of lines.slice(1)) {
  if (!line) continue;
  const sep = [line.indexOf("\t"), line.indexOf("\t", line.indexOf("\t") + 1), line.indexOf("\t", line.indexOf("\t", line.indexOf("\t") + 1) + 1)];
  const fid = line.slice(0, sep[0]);
  const context = line.slice(sep[0] + 1, sep[1]);
  const payload = line.slice(sep[2] + 1);
  console.log(`${fid}\t${inspect(unescape(payload), context).verdict}`);
}
