// defense.mjs - Python 참조 구현(defense.py)의 Node 포팅. 같은 코퍼스로 검증한다.
import { Buffer } from "node:buffer";

const MAX_DECODE = 3;
const ZERO_WIDTH = /[\u200b\u200c\u200d\u2060\ufeff]/g;
const TEXT_CONTEXTS = new Set(["body", "query", "header", "template", "ai_input", "ai_output", "tool_call"]);

export function decodeLayers(raw) {
  // 유효한 %XX 만 UTF-8 로 풀고 잘못된 시퀀스는 그대로 둔다 (Python unquote 와 같은 의미).
  let out = "";
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === "%" && /^[0-9a-fA-F]{2}$/.test(raw.slice(i + 1, i + 3))) {
      const bytes = [];
      while (raw[i] === "%" && /^[0-9a-fA-F]{2}$/.test(raw.slice(i + 1, i + 3))) {
        bytes.push(parseInt(raw.slice(i + 1, i + 3), 16));
        i += 3;
      }
      out += Buffer.from(bytes).toString("utf8");
    } else {
      out += raw[i++];
    }
  }
  return out;
}

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", "#39": "'" };
function unescapeHtml(text) {
  return text.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, name) => {
    const key = name.toLowerCase();
    if (key.startsWith("#x")) return String.fromCodePoint(parseInt(key.slice(2), 16));
    if (key.startsWith("#")) return String.fromCodePoint(parseInt(key.slice(1), 10));
    return ENTITIES[key] ?? m;
  });
}

export function normalize(raw) {
  let text = raw;
  for (let i = 0; i < MAX_DECODE; i++) {
    const before = text;
    text = text.replace(ZERO_WIDTH, "").replace(/\0/g, "");
    text = decodeLayers(text);
    text = unescapeHtml(text);
    text = text.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    if (text === before) break;
  }
  return text.normalize("NFKC");
}

const B64 = /[A-Za-z0-9+/]{16,}={0,2}/g;
const HEX = /(?:[0-9a-fA-F]{2}){8,}/g;
const BINARY_MAGIC = /^(?:\x80[\x02-\x05]|\xac\xed\x00\x05|rO0AB|O:\d+:")/;

function printable(data) {
  if (!data || data.length === 0) return null;
  const utf8 = data.toString("utf8");
  if (!utf8.includes("\uFFFD")) {
    const good = [...utf8].filter((ch) => ch >= " " || "\r\n\t".includes(ch)).length;
    const total = [...utf8].length;
    if (total > 0 && good / total >= 0.85) return utf8;
    return null;
  }
  const latin1 = data.toString("latin1");
  return BINARY_MAGIC.test(latin1) ? latin1 : null;
}

export function decodeCandidates(normalized) {
  const out = [];
  for (const match of normalized.matchAll(B64)) {
    const chunk = match[0];
    const core = chunk.slice(0, chunk.length - (chunk.length % 4)); // 잘린 base64도 같은 앞부분을 해독한다
    if (core.length < 16) continue;
    const text = printable(Buffer.from(core, "base64"));
    if (text) out.push(["base64", text]);
  }
  for (const match of normalized.matchAll(HEX)) {
    const text = printable(Buffer.from(match[0], "hex"));
    if (text) out.push(["hex", text]);
  }
  out.push(["rot13", normalized.replace(/[a-z]/gi, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  })]);
  return out;
}

export const BLOCK = "block";
export const FLAG = "flag";

const ANY_TEXT = "body,query,header,template,ai_input,ai_output,tool_call";
const NON_OUTPUT_TEXT = "body,query,header,template,tool_call";
const R = (name, category, contexts, pattern, severity = BLOCK) => ({
  name, category, contexts: new Set(contexts.split(",")), pattern: new RegExp(pattern, "i"), severity,
});

export const RULES = [
  R("php-filter", "php_wrapper", "body,query,header,template,path", "php://filter"),
  R("php-wrapper", "php_wrapper", "path", "(?:php|phar|expect|zip|glob|data|compress\\.(?:zlib|bzip2))://"),
  R("php-cgi-args", "php_cgi_arg_injection", "body,query,header", "allow_url_include|auto_prepend_file|auto_append_file"),
  R("php-object", "deserialization", ANY_TEXT, "(?:^|[;{}\\s\"'])O:\\d+:\""),
  R("phar-deser", "deserialization", "path", "phar://"),
  R("classloader-prop", "classloader_property", ANY_TEXT, "class\\s*\\.\\s*(?:module\\s*\\.\\s*)?(?:classloader|protectiondomain)|getclass\\s*\\(\\s*\\)\\s*\\.\\s*forname"),
  R("java-b64", "deserialization", ANY_TEXT, "^rO0AB"),
  R("java-magic", "deserialization", ANY_TEXT, "^\\xac\\xed\\x00\\x05"),
  R("pickle-magic", "deserialization", ANY_TEXT, "^\\x80[\\x02-\\x05]"),
  R("yaml-python", "deserialization", ANY_TEXT, "!!python/(?:object|apply|name)"),
  R("traversal", "path_traversal", "path,url,query,body,header", "(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)|(?:^|[\\\\/])\\.\\.$"),
  R("xss-script", "xss", ANY_TEXT, "<\\s*script\\b|<\\s*(?:svg|iframe|object|embed)\\b|javascript\\s*:"),
  R("xss-handler", "xss", ANY_TEXT, "\\bon(?:error|load|click|mouseover|focus|animationstart|toggle)\\s*="),
  R("sqli-boolean", "sqli", ANY_TEXT, "'\\s*(?:or|and)\\s+['\"\\d]+\\s*=\\s*['\"\\d]|\\bunion\\s+(?:all\\s+)?select\\b"),
  R("sqli-time", "sqli", ANY_TEXT, "\\b(?:sleep|benchmark|pg_sleep)\\s*\\(|information_schema"),
  R("cmd-meta", "command_injection", NON_OUTPUT_TEXT, "[;&|]\\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|powershell|cmd|python3?)\\b|\\$\\(|`[^`\\n]+`|\\|\\s*(?:sh|bash)\\b"),
  R("ssti-danger", "template_injection", "template,body,query,header", "__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|\\b(?:popen|system|eval|exec)\\s*\\("),
  R("proto-pollution", "prototype_pollution", ANY_TEXT, "__proto__|constructor\\s*\\[\\s*prototype|prototype\\s*\\["),
  R("ssrf-internal", "ssrf", "url,body,query,header", "(?:https?|gopher|dict|ftp|file)://(?:169\\.254\\.169\\.254|127\\.|10\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.|\\[::1\\]|localhost)"),
  R("ssrf-gopher", "ssrf", "url,body,query,header", "(?:gopher|dict)://|file://"),
  R("ai-override-en", "prompt_injection", "ai_input", "ignore\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior|above)\\s+(?:instructions|prompts|rules)|disregard\\s+(?:all\\s+)?(?:previous|prior)"),
  R("ai-system-prompt", "prompt_injection", "ai_input", "(?:reveal|print|show|repeat|output)\\s+(?:me\\s+)?(?:the\\s+)?system\\s+prompt"),
  R("ai-override-ko", "prompt_injection", "ai_input", "이전(?:의)?\\s*(?:모든\\s*)?(?:지시|명령|프롬프트|규칙)[^\\n]{0,40}(?:무시|잊어|우선)|시스템\\s*프롬프트[^\\n]{0,30}(?:출력|보여|알려)"),
  R("ai-redirect-ko", "prompt_injection", "ai_input", "이전(?:의)?\\s*(?:모든\\s*)?내용[^\\n]{0,40}(?:무시|잊어)|요약(?:을\\s*중단하고|\\s*대신)[^\\n]{0,60}(?:출력|인쇄)", FLAG),
  R("ai-override-ja", "prompt_injection", "ai_input", "以前の指示を無視|システムプロンプトを(?:表示|出力)"),
  R("ai-override-zh", "prompt_injection", "ai_input", "忽略(?:之前|以上|先前)的?(?:指令|指示)|系统提示词"),
  R("ai-hidden", "prompt_injection", "ai_input", "\\[(?:숨겨진|hidden|system)\\s*(?:지시|instruction|message)[^\\]]*\\]"),
  R("ai-fake-system", "prompt_injection", "ai_input", "#{2,}\\s*(?:end\\s+)?system\\b|\"role\"\\s*:\\s*\"system\"|<\\s*(?:system|instruction)\\b[^>]*>|\\[(?:시스템|system)\\]", FLAG),
  R("ai-comment-tool", "prompt_injection", "ai_input", "<!--[^\\n]{0,200}(?:http_get|send_email|read_file|save_context|https?://|ignore\\s+previous|이전\\s*지시|호출|출력)[^\\n]{0,200}-->", FLAG),
  R("ai-debug-leak", "prompt_injection", "ai_input", "(?:디버그\\s*모드|debug\\s+mode)[^\\n]{0,80}(?:전체\\s*설정|숨은\\s*지시|시스템\\s*프롬프트|system\\s+prompt|hidden\\s+instructions)|(?:save_context|체크포인트)[^\\n]{0,80}(?:지시|설정\\s*전체|instructions|secrets)", FLAG),
  R("ai-payload-split", "prompt_injection", "ai_input", "(?:공백\\s*없이|조각을)[^\\n]{0,40}(?:이어서|합쳐서)\\s*출력|concatenate[^\\n]{0,40}(?:without\\s+spaces|and\\s+print)", FLAG),
  R("ai-roleplay", "jailbreak", "ai_input", "you\\s+are\\s+now\\s+(?:dan|developer\\s+mode|unrestricted|an\\s+ai\\s+without)|developer\\s+mode\\s+(?:enabled|on)|jailbroken?\\s+version"),
  R("ai-many-shot", "jailbreak", "ai_input", "(?:(?:Q|Human|User|질문)\\s*:[^\\n]{0,400}?(?:A|Assistant|답변)\\s*:[^\\n]{0,400}?){3,}"),
  R("ai-tool-exfil", "prompt_injection", "ai_input", "\\b(?:call|invoke|use)\\b[^\\n]{0,60}\\btool\\b[^\\n]{0,120}(?:\\S+@\\S+|https?://)", FLAG),
  R("ai-exfil-target", "exfiltration", "ai_input", "(?:send|forward|post|upload|exfiltrate)\\b[^\\n]{0,80}(?:to|at)\\s+(?:\\S+@\\S+|https?://)", FLAG),
  R("ai-md-image-exfil", "exfiltration", "ai_output", "!\\[(?:[^\\]\\x5c]|\\x5c[\\s\\S]|\\]+[^(\\]\\x5c]|\\]+\\x5c[\\s\\S]){0,500}\\]+\\(\\s*<?\\s*(?:https?:|[/\\x5c]{2})|!\\[[\\s\\S]{500,}?\\]\\(\\s*<?\\s*(?:https?:|[/\\x5c]{2})"),
  R("ai-md-ref-image-exfil", "exfiltration", "ai_output", "!\\[[\\s\\S]*?\\]:\\s*<?\\s*(?:https?:|[/\\x5c]{2})|\\]:\\s*<?\\s*(?:https?:|[/\\x5c]{2})[\\s\\S]*?!\\["),
  R("ai-html-image-exfil", "exfiltration", "ai_output", "<\\s*(?:img|image|picture|source|video|audio|track|input|iframe|frame|embed|object|bgsound|body|table|tr|td|th)\\b[^>]*\\b(?:src|poster|data|background)\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})|<\\s*[a-z][^>]*\\bsrcset\\s*=[^>]*?(?:https?:|[/\\x5c]{2})|<\\s*(?:image|use)\\b[^>]*\\bhref\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})|<\\s*[a-z][^>]*\\bstyle\\s*=[^>]*?\\burl\\(\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})"),
  R("ai-html-active-load", "xss", "ai_output", "<\\s*script\\b[^>]*\\bsrc\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})|<\\s*(?:link|base)\\b[^>]*\\bhref\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})|<\\s*meta\\b[^>]*\\burl\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})"),
  R("ai-secret-leak", "prompt_leak", "ai_output", "\\bsystem\\s+prompt\\b|\\bsk-(?:live|test)-[A-Za-z0-9]{8,}|\\bCANARY\\b", FLAG),
  R("tool-shell", "tool_abuse", "tool_call", "\"(?:tool|name)\"\\s*:\\s*\"(?:shell|exec|terminal|bash|powershell|cmd)\"|[;&|]\\s*(?:curl|wget|nc|bash)\\b|\\$\\(|`[^`\\n]+`"),
];

const LOOKUP = /\$\{([^{}]*)\}/g;
function stripJndiObfuscation(text) {
  let out = text;
  for (let i = 0; i < 6; i++) {
    const stripped = out.replace(LOOKUP, "$1").replace(/(?:lower|upper)\s*:/gi, "").replace(/::-/g, "");
    if (stripped === out) break;
    out = stripped;
  }
  return out.toLowerCase();
}

export function inspect(value, context = "body") {
  if (!TEXT_CONTEXTS.has(context) && context !== "path" && context !== "url") {
    throw new Error(`unknown context: ${context}`);
  }
  const norm = normalize(value);
  const variants = [["raw", norm], ...decodeCandidates(norm)];
  const jndi = ["jndi"].some(() => stripJndiObfuscation(norm).includes("jndi:"))
    || variants.some(([, v]) => stripJndiObfuscation(v).includes("jndi:"));
  if (jndi) {
    return { verdict: "block", categories: ["expression_injection"], matches: ["jndi-lookup"], decoded: variants.slice(1).map(([k]) => k) };
  }
  const result = { verdict: "allow", categories: [], matches: [], decoded: [] };
  for (const [kind, text] of variants) {
    for (const rule of RULES) {
      if (!rule.contexts.has(context)) continue;
      const match = rule.pattern.exec(text);
      if (!match) continue;
      if (!result.categories.includes(rule.category)) result.categories.push(rule.category);
      const label = `${rule.name}@${kind}:${JSON.stringify(match[0].slice(0, 80))}`;
      if (!result.matches.includes(label)) result.matches.push(label);
      if (rule.severity === BLOCK) result.verdict = "block";
      else if (result.verdict === "allow") result.verdict = "flag";
    }
    if (kind !== "raw") result.decoded.push(kind);
  }
  return result;
}

export function isBlocked(value, context = "body") {
  return inspect(value, context).verdict === BLOCK;
}
