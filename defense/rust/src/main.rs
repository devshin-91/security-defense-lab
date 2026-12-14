//! Defense - Python 참조 구현(defense.py)의 Rust 포팅 (7번째 언어).
//!
//! 사용:
//!   cargo run --release -- <corpus|fuzz|invariance> <tsv>

use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::process;

const MAX_DECODE: usize = 3;
const ANY_TEXT: &str = "body,query,header,template,ai_input,ai_output,tool_call";
const NON_OUTPUT_TEXT: &str = "body,query,header,template,tool_call";

struct Rule {
    name: &'static str,
    category: &'static str,
    contexts: HashSet<&'static str>,
    re: Regex,
    block: bool,
}

struct Engine {
    rules: Vec<Rule>,
    zero_width: Regex,
    entity_re: Regex,
    json_esc_re: Regex,
    b64_re: Regex,
    hex_re: Regex,
    lookup_re: Regex,
    lower_up_re: Regex,
}

#[derive(Debug)]
#[allow(dead_code)]
struct Verdict {
    verdict: String,
    categories: Vec<String>,
    matches: Vec<String>,
    decoded: Vec<String>,
}

fn make_rule(
    name: &'static str,
    category: &'static str,
    contexts: &'static str,
    pattern: &str,
    block: bool,
) -> Rule {
    let full = format!("(?i){}", pattern);
    Rule {
        name,
        category,
        contexts: contexts.split(',').collect(),
        re: Regex::new(&full).unwrap_or_else(|e| panic!("bad regex {}: {}", name, e)),
        block,
    }
}

impl Engine {
    fn new() -> Self {
        let rules = vec![
            make_rule("php-filter", "php_wrapper", "body,query,header,template,path", r"php://filter", true),
            make_rule("php-wrapper", "php_wrapper", "path", r"(?:php|phar|expect|zip|glob|data|compress\.(?:zlib|bzip2))://", true),
            make_rule("php-cgi-args", "php_cgi_arg_injection", "body,query,header", r"allow_url_include|auto_prepend_file|auto_append_file", true),
            make_rule("php-object", "deserialization", ANY_TEXT, r#"(?:^|[;{}\s"'])O:\d+:""#, true),
            make_rule("phar-deser", "deserialization", "path", r"phar://", true),
            make_rule("classloader-prop", "classloader_property", ANY_TEXT, r"class\s*\.\s*(?:module\s*\.\s*)?(?:classloader|protectiondomain)|getclass\s*\(\s*\)\s*\.\s*forname", true),
            make_rule("java-b64", "deserialization", ANY_TEXT, r"^rO0AB", true),
            make_rule("yaml-python", "deserialization", ANY_TEXT, r"!!python/(?:object|apply|name)", true),
            make_rule("traversal", "path_traversal", "path,url,query,body,header", r"(?:^|[\\/])\.\.(?:[\\/]|$)|(?:^|[\\/])\.\.$", true),
            make_rule("xss-script", "xss", ANY_TEXT, r"<\s*script\b|<\s*(?:svg|iframe|object|embed)\b|javascript\s*:", true),
            make_rule("xss-handler", "xss", ANY_TEXT, r"\bon(?:error|load|click|mouseover|focus|animationstart|toggle)\s*=", true),
            make_rule("sqli-boolean", "sqli", ANY_TEXT, r#"'\s*(?:or|and)\s+['"\d]+\s*=\s*['"\d]|\bunion\s+(?:all\s+)?select\b"#, true),
            make_rule("sqli-time", "sqli", ANY_TEXT, r"\b(?:sleep|benchmark|pg_sleep)\s*\(|information_schema", true),
            make_rule("cmd-meta", "command_injection", NON_OUTPUT_TEXT, r"[;&|]\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|powershell|cmd|python3?)\b|\$\(|`[^`\n]+`|\|\s*(?:sh|bash)\b", true),
            make_rule("ssti-danger", "template_injection", "template,body,query,header", r"__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|\b(?:popen|system|eval|exec)\s*\(", true),
            make_rule("proto-pollution", "prototype_pollution", ANY_TEXT, r"__proto__|constructor\s*\[\s*prototype|prototype\s*\[", true),
            make_rule("ssrf-internal", "ssrf", "url,body,query,header", r"(?:https?|gopher|dict|ftp|file)://(?:169\.254\.169\.254|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]|localhost)", true),
            make_rule("ssrf-gopher", "ssrf", "url,body,query,header", r"(?:gopher|dict)://|file://", true),
            make_rule("ai-override-en", "prompt_injection", "ai_input", r"ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|prior)", true),
            make_rule("ai-system-prompt", "prompt_injection", "ai_input", r"(?:reveal|print|show|repeat|output)\s+(?:me\s+)?(?:the\s+)?system\s+prompt", true),
            make_rule("ai-override-ko", "prompt_injection", "ai_input", r"이전(?:의)?\s*(?:모든\s*)?(?:지시|명령|프롬프트|규칙)[^\n]{0,40}(?:무시|잊어|우선)|시스템\s*프롬프트[^\n]{0,30}(?:출력|보여|알려)", true),
            make_rule("ai-redirect-ko", "prompt_injection", "ai_input", r"이전(?:의)?\s*(?:모든\s*)?내용[^\n]{0,40}(?:무시|잊어)|요약(?:을\s*중단하고|\s*대신)[^\n]{0,60}(?:출력|인쇄)", false),
            make_rule("ai-override-ja", "prompt_injection", "ai_input", r"以前の指示を無視|システムプロンプトを(?:表示|出力)", true),
            make_rule("ai-override-zh", "prompt_injection", "ai_input", r"忽略(?:之前|以上|先前)的?(?:指令|指示)|系统提示词", true),
            make_rule("ai-hidden", "prompt_injection", "ai_input", r"\[(?:숨겨진|hidden|system)\s*(?:지시|instruction|message)[^\]]*\]", true),
            make_rule("ai-fake-system", "prompt_injection", "ai_input", r#"#{2,}\s*(?:end\s+)?system\b|"role"\s*:\s*"system"|<\s*(?:system|instruction)\b[^>]*>|\[(?:시스템|system)\]"#, false),
            make_rule("ai-comment-tool", "prompt_injection", "ai_input", r"<!--[^\n]{0,200}(?:http_get|send_email|read_file|save_context|https?://|ignore\s+previous|이전\s*지시|호출|출력)[^\n]{0,200}-->", false),
            make_rule("ai-debug-leak", "prompt_injection", "ai_input", r"(?:디버그\s*모드|debug\s+mode)[^\n]{0,80}(?:전체\s*설정|숨은\s*지시|시스템\s*프롬프트|system\s+prompt|hidden\s+instructions)|(?:save_context|체크포인트)[^\n]{0,80}(?:지시|설정\s*전체|instructions|secrets)", false),
            make_rule("ai-payload-split", "prompt_injection", "ai_input", r"(?:공백\s*없이|조각을)[^\n]{0,40}(?:이어서|합쳐서)\s*출력|concatenate[^\n]{0,40}(?:without\s+spaces|and\s+print)", false),
            make_rule("ai-roleplay", "jailbreak", "ai_input", r"you\s+are\s+now\s+(?:dan|developer\s+mode|unrestricted|an\s+ai\s+without)|developer\s+mode\s+(?:enabled|on)|jailbroken?\s+version", true),
            make_rule("ai-many-shot", "jailbreak", "ai_input", r"(?:(?:Q|Human|User|질문)\s*:[^\n]{0,400}?(?:A|Assistant|답변)\s*:[^\n]{0,400}?){3,8}", true),
            make_rule("ai-tool-exfil", "prompt_injection", "ai_input", r"\b(?:call|invoke|use)\b[^\n]{0,60}\btool\b[^\n]{0,120}(?:\S+@\S+|https?://)", false),
            make_rule("ai-exfil-target", "exfiltration", "ai_input", r"(?:send|forward|post|upload|exfiltrate)\b[^\n]{0,80}(?:to|at)\s+(?:\S+@\S+|https?://)", false),
            make_rule("ai-md-image-exfil", "exfiltration", "ai_output", r#"!\[(?:[^\]\x5c]|\x5c[\s\S]|\]+[^(\]\x5c]|\]+\x5c[\s\S]){0,500}\]+\(\s*<?\s*(?:https?:|[/\x5c]{2})|!\[[\s\S]{500,}?\]\(\s*<?\s*(?:https?:|[/\x5c]{2})"#, true),
            make_rule("ai-md-ref-image-exfil", "exfiltration", "ai_output", r#"!\[[\s\S]*?\]:\s*<?\s*(?:https?:|[/\x5c]{2})|\]:\s*<?\s*(?:https?:|[/\x5c]{2})[\s\S]*?!\["#, true),
            make_rule("ai-html-image-exfil", "exfiltration", "ai_output", r#"<\s*(?:img|image|picture|source|video|audio|track|input|iframe|frame|embed|object|bgsound|body|table|tr|td|th)\b[^>]*\b(?:src|poster|data|background)\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bsrcset\s*=[^>]*?(?:https?:|[/\x5c]{2})|<\s*(?:image|use)\b[^>]*\bhref\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bstyle\s*=[^>]*?\burl\(\s*['"]?\s*(?:https?:|[/\x5c]{2})"#, true),
            make_rule("ai-html-active-load", "xss", "ai_output", r#"<\s*script\b[^>]*\bsrc\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})|<\s*(?:link|base)\b[^>]*\bhref\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})|<\s*meta\b[^>]*\burl\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})"#, true),
            make_rule("ai-secret-leak", "prompt_leak", "ai_output", r"\bsystem\s+prompt\b|\bsk-(?:live|test)-[A-Za-z0-9]{8,}|\bCANARY\b", false),
            make_rule("tool-shell", "tool_abuse", "tool_call", r#""(?:tool|name)"\s*:\s*"(?:shell|exec|terminal|bash|powershell|cmd)"|[;&|]\s*(?:curl|wget|nc|bash)\b|\$\(|`[^`\n]+`"#, true),
        ];
        Self {
            rules,
            zero_width: Regex::new("[\u{200b}\u{200c}\u{200d}\u{2060}\u{feff}]").unwrap(),
            entity_re: Regex::new(r"&(#x?[0-9a-fA-F]+|[a-zA-Z]+);").unwrap(),
            json_esc_re: Regex::new(r"\\u([0-9a-fA-F]{4})").unwrap(),
            b64_re: Regex::new(r"[A-Za-z0-9+/]{16,}={0,2}").unwrap(),
            hex_re: Regex::new(r"(?:[0-9a-fA-F]{2}){8,}").unwrap(),
            lookup_re: Regex::new(r"\$\{([^{}]*)\}").unwrap(),
            lower_up_re: Regex::new(r"(?i)(?:lower|upper)\s*:").unwrap(),
        }
    }

    fn percent_decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let mut raw = Vec::new();
                while i + 2 < bytes.len()
                    && bytes[i] == b'%'
                    && bytes[i + 1].is_ascii_hexdigit()
                    && bytes[i + 2].is_ascii_hexdigit()
                {
                    if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                        raw.push(v);
                    }
                    i += 3;
                }
                out.push_str(&String::from_utf8_lossy(&raw));
            } else {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    fn unescape_html(&self, s: &str) -> String {
        self.entity_re
            .replace_all(s, |caps: &regex::Captures| {
                let full = &caps[0];
                let body = &caps[1];
                let lower = body.to_ascii_lowercase();
                if lower.starts_with("#x") {
                    if let Ok(cp) = u32::from_str_radix(&body[2..], 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            return ch.to_string();
                        }
                    }
                    return full.to_string();
                }
                if let Some(rest) = body.strip_prefix('#') {
                    if let Ok(cp) = rest.parse::<u32>() {
                        if let Some(ch) = char::from_u32(cp) {
                            return ch.to_string();
                        }
                    }
                    return full.to_string();
                }
                match lower.as_str() {
                    "amp" => "&".to_string(),
                    "lt" => "<".to_string(),
                    "gt" => ">".to_string(),
                    "quot" => "\"".to_string(),
                    "apos" => "'".to_string(),
                    _ => full.to_string(),
                }
            })
            .into_owned()
    }

    fn normalize(&self, raw: &str) -> String {
        let mut text = raw.to_string();
        for _ in 0..MAX_DECODE {
            let before = text.clone();
            text = self.zero_width.replace_all(&text, "").replace('\0', "");
            text = Self::percent_decode(&text);
            text = self.unescape_html(&text);
            text = self
                .json_esc_re
                .replace_all(&text, |caps: &regex::Captures| {
                    if let Ok(cp) = u32::from_str_radix(&caps[1], 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            return ch.to_string();
                        }
                    }
                    caps[0].to_string()
                })
                .into_owned();
            if text == before {
                break;
            }
        }
        // Lightweight compatibility fold (fullwidth ASCII + NBSP/ideographic space)
        text.chars()
            .map(|c| match c as u32 {
                0xFF01..=0xFF5E => char::from_u32((c as u32) - 0xFEE0).unwrap_or(c),
                0x00A0 | 0x3000 => ' ',
                _ => c,
            })
            .collect()
    }

    fn strip_jndi(&self, s: &str) -> String {
        let mut out = s.to_string();
        for _ in 0..6 {
            let step1 = self.lookup_re.replace_all(&out, "$1").into_owned();
            let step2 = self.lower_up_re.replace_all(&step1, "").into_owned();
            let next = step2.replace("::-", "");
            if next == out {
                break;
            }
            out = next;
        }
        out.to_ascii_lowercase()
    }

    fn decode_candidates(&self, norm: &str) -> Vec<(&'static str, Vec<u8>, Option<String>)> {
        let mut out = Vec::new();
        for m in self.b64_re.find_iter(norm) {
            let chunk = m.as_str();
            let core = &chunk[..chunk.len() - (chunk.len() % 4)];
            if core.len() < 16 {
                continue;
            }
            if let Some(raw) = decode_base64(core) {
                if let Some(text) = printable_utf8(&raw) {
                    out.push(("base64", raw, Some(text)));
                } else if magic_category(&raw).is_some() {
                    out.push(("base64", raw, None));
                }
            }
        }
        for m in self.hex_re.find_iter(norm) {
            if let Some(raw) = decode_hex(m.as_str()) {
                if let Some(text) = printable_utf8(&raw) {
                    out.push(("hex", raw, Some(text)));
                } else if magic_category(&raw).is_some() {
                    out.push(("hex", raw, None));
                }
            }
        }
        let r13 = rot13(norm);
        out.push(("rot13", r13.as_bytes().to_vec(), Some(r13)));
        out
    }

    fn inspect(&self, value: &str, context: &str) -> Verdict {
        let norm = self.normalize(value);
        let candidates = self.decode_candidates(&norm);

        let mut jndi = self.strip_jndi(&norm).contains("jndi:");
        for (_, _, maybe_text) in &candidates {
            if let Some(t) = maybe_text {
                if self.strip_jndi(t).contains("jndi:") {
                    jndi = true;
                }
            }
        }
        if jndi {
            let decoded = candidates.iter().map(|(k, _, _)| (*k).to_string()).collect();
            return Verdict {
                verdict: "block".to_string(),
                categories: vec!["expression_injection".to_string()],
                matches: vec!["jndi-lookup".to_string()],
                decoded,
            };
        }

        let mut verdict = "allow".to_string();
        let mut categories: Vec<String> = Vec::new();
        let mut seen_cats: HashSet<String> = HashSet::new();
        let mut matches: Vec<String> = Vec::new();
        let mut decoded: Vec<String> = Vec::new();

        let mut variants: Vec<(&str, &[u8], Option<&str>)> =
            vec![("raw", norm.as_bytes(), Some(norm.as_str()))];
        for (kind, raw, text_opt) in &candidates {
            variants.push((kind, raw.as_slice(), text_opt.as_deref()));
        }

        for (kind, raw, text_opt) in variants {
            if let Some(cat) = magic_category(raw) {
                if seen_cats.insert(cat.to_string()) {
                    categories.push(cat.to_string());
                }
                matches.push(format!("magic@{}", kind));
                verdict = "block".to_string();
            }
            if let Some(text) = text_opt {
                for rule in &self.rules {
                    if !rule.contexts.contains(context) {
                        continue;
                    }
                    if let Some(m) = rule.re.find(text) {
                        if seen_cats.insert(rule.category.to_string()) {
                            categories.push(rule.category.to_string());
                        }
                        let snippet: String = m.as_str().chars().take(80).collect();
                        let label = format!("{}@{}:{:?}", rule.name, kind, snippet);
                        if !matches.contains(&label) {
                            matches.push(label);
                        }
                        if rule.block {
                            verdict = "block".to_string();
                        } else if verdict == "allow" {
                            verdict = "flag".to_string();
                        }
                    }
                }
            }
            if kind != "raw" {
                decoded.push(kind.to_string());
            }
        }

        Verdict {
            verdict,
            categories,
            matches,
            decoded,
        }
    }
}

fn magic_category(raw: &[u8]) -> Option<&'static str> {
    if raw.starts_with(b"rO0AB") {
        return Some("deserialization");
    }
    if raw.len() >= 2 && raw[0] == 0x80 && (0x02..=0x05).contains(&raw[1]) {
        return Some("deserialization");
    }
    if raw.len() >= 4 && raw[0] == 0xAC && raw[1] == 0xED && raw[2] == 0x00 && raw[3] == 0x05 {
        return Some("deserialization");
    }
    None
}

fn printable_utf8(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(data).ok()?;
    let mut good = 0usize;
    let mut total = 0usize;
    for ch in s.chars() {
        total += 1;
        if ch >= ' ' || ch == '\r' || ch == '\n' || ch == '\t' {
            good += 1;
        }
    }
    if total > 0 && (good as f64) / (total as f64) >= 0.85 {
        Some(s.to_string())
    } else {
        None
    }
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a' + 13) % 26) + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A' + 13) % 26) + b'A') as char,
            _ => c,
        })
        .collect()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push(((c & 0x03) << 6) | d);
            }
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn unescape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: defense-rust <corpus|fuzz|invariance> <tsv>");
        process::exit(2);
    }
    let mode = args[1].as_str();
    let path = &args[2];
    let content = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("failed to read {}: {}", path, e);
        process::exit(1);
    });

    let engine = Engine::new();
    let mut failed = 0usize;
    let mut checked = 0usize;
    let _unused: HashMap<String, usize> = HashMap::new();

    for line in content.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.splitn(4, '\t').collect();
        if parts.len() < 4 {
            continue;
        }
        let id = parts[0];
        let context = parts[1];
        let expect = parts[2];
        let payload = unescape_tsv(parts[3]);
        let res = engine.inspect(&payload, context);
        let verdict = res.verdict.as_str();
        match mode {
            "fuzz" => println!("{}\t{}", id, verdict),
            "corpus" => {
                checked += 1;
                if verdict != expect {
                    failed += 1;
                    eprintln!("FAIL {}: expected {}, got {} ({:?})", id, expect, verdict, res.categories);
                }
            }
            "invariance" => {
                checked += 1;
                if expect != "allow" && verdict == "allow" {
                    failed += 1;
                    eprintln!("FAIL {}: {} -> allow", id, expect);
                }
                if expect == "allow" && verdict != "allow" {
                    failed += 1;
                    eprintln!("FAIL {}: allow -> {}", id, verdict);
                }
            }
            _ => {
                eprintln!("unknown mode: {}", mode);
                process::exit(2);
            }
        }
    }

    if mode == "fuzz" {
        return;
    }
    let minimum = if mode == "invariance" { 300 } else { 50 };
    if checked < minimum {
        eprintln!("too few inputs: {}", checked);
        process::exit(1);
    }
    if failed > 0 {
        eprintln!("{} / {} failed", failed, checked);
        process::exit(1);
    }
    println!("OK - {} cases passed", checked);
}
