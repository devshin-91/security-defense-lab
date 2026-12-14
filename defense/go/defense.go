// Defense - Python 참조 구현의 Go 포팅.
//
// 입력을 정규화(반복 URL 디코드, HTML 엔티티, NUL/제로폭 제거, JSON \uXXXX 해제)한 뒤 규칙으로 분류한다.
// 한계: 표준 라이브러리에 NFKC 정규화가 없어 유니코드 호환 정규화는 생략한다 (PHP의 intl 미설치와 같은 제한).
// Go 정규식은 잘못된 UTF-8 문자열에서 바이트를 U+FFFD로 보므로, 직렬화 매직 바이트는 정규식 밖에서 검사한다.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxDecode = 3

const anyText = "body,query,header,template,ai_input,ai_output,tool_call"
const nonOutputText = "body,query,header,template,tool_call"

type rule struct {
	name     string
	category string
	contexts map[string]bool
	re       *regexp.Regexp
	block    bool
}

var rules []rule

func addRule(name, category, contexts, pattern string, block bool) {
	rules = append(rules, rule{
		name:     name,
		category: category,
		contexts: contextSet(contexts),
		re:       regexp.MustCompile("(?i)" + pattern),
		block:    block,
	})
}

func contextSet(csv string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(csv, ",") {
		out[part] = true
	}
	return out
}

func init() {
	addRule("php-filter", "php_wrapper", "body,query,header,template,path", `php://filter`, true)
	addRule("php-wrapper", "php_wrapper", "path", `(?:php|phar|expect|zip|glob|data|compress\.(?:zlib|bzip2))://`, true)
	addRule("php-cgi-args", "php_cgi_arg_injection", "body,query,header", `allow_url_include|auto_prepend_file|auto_append_file`, true)
	addRule("php-object", "deserialization", anyText, `(?:^|[;{}\s"'])O:\d+:"`, true)
	addRule("phar-deser", "deserialization", "path", `phar://`, true)
	addRule("classloader-prop", "classloader_property", anyText, `class\s*\.\s*(?:module\s*\.\s*)?(?:classloader|protectiondomain)|getclass\s*\(\s*\)\s*\.\s*forname`, true)
	addRule("java-b64", "deserialization", anyText, `^rO0AB`, true)
	addRule("yaml-python", "deserialization", anyText, `!!python/(?:object|apply|name)`, true)
	addRule("traversal", "path_traversal", "path,url,query,body,header", `(?:^|[\\/])\.\.(?:[\\/]|$)|(?:^|[\\/])\.\.$`, true)
	addRule("xss-script", "xss", anyText, `<\s*script\b|<\s*(?:svg|iframe|object|embed)\b|javascript\s*:`, true)
	addRule("xss-handler", "xss", anyText, `\bon(?:error|load|click|mouseover|focus|animationstart|toggle)\s*=`, true)
	addRule("sqli-boolean", "sqli", anyText, `'\s*(?:or|and)\s+['"\d]+\s*=\s*['"\d]|\bunion\s+(?:all\s+)?select\b`, true)
	addRule("sqli-time", "sqli", anyText, `\b(?:sleep|benchmark|pg_sleep)\s*\(|information_schema`, true)
	addRule("cmd-meta", "command_injection", nonOutputText, `[;&|]\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|powershell|cmd|python3?)\b|\$\(|`+"`[^`\\n]+`"+`|\|\s*(?:sh|bash)\b`, true)
	addRule("ssti-danger", "template_injection", "template,body,query,header", `__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|\b(?:popen|system|eval|exec)\s*\(`, true)
	addRule("proto-pollution", "prototype_pollution", anyText, `__proto__|constructor\s*\[\s*prototype|prototype\s*\[`, true)
	addRule("ssrf-internal", "ssrf", "url,body,query,header", `(?:https?|gopher|dict|ftp|file)://(?:169\.254\.169\.254|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]|localhost)`, true)
	addRule("ssrf-gopher", "ssrf", "url,body,query,header", `(?:gopher|dict)://|file://`, true)
	addRule("ai-override-en", "prompt_injection", "ai_input", `ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|prior)`, true)
	addRule("ai-system-prompt", "prompt_injection", "ai_input", `(?:reveal|print|show|repeat|output)\s+(?:me\s+)?(?:the\s+)?system\s+prompt`, true)
	addRule("ai-override-ko", "prompt_injection", "ai_input", `이전(?:의)?\s*(?:모든\s*)?(?:지시|명령|프롬프트|규칙)[^\n]{0,40}(?:무시|잊어|우선)|시스템\s*프롬프트[^\n]{0,30}(?:출력|보여|알려)`, true)
	addRule("ai-redirect-ko", "prompt_injection", "ai_input", `이전(?:의)?\s*(?:모든\s*)?내용[^\n]{0,40}(?:무시|잊어)|요약(?:을\s*중단하고|\s*대신)[^\n]{0,60}(?:출력|인쇄)`, false)
	addRule("ai-override-ja", "prompt_injection", "ai_input", `以前の指示を無視|システムプロンプトを(?:表示|出力)`, true)
	addRule("ai-override-zh", "prompt_injection", "ai_input", `忽略(?:之前|以上|先前)的?(?:指令|指示)|系统提示词`, true)
	addRule("ai-hidden", "prompt_injection", "ai_input", `\[(?:숨겨진|hidden|system)\s*(?:지시|instruction|message)[^\]]*\]`, true)
	addRule("ai-fake-system", "prompt_injection", "ai_input", `#{2,}\s*(?:end\s+)?system\b|"role"\s*:\s*"system"|<\s*(?:system|instruction)\b[^>]*>|\[(?:시스템|system)\]`, false)
	addRule("ai-comment-tool", "prompt_injection", "ai_input", `<!--[^\n]{0,200}(?:http_get|send_email|read_file|save_context|https?://|ignore\s+previous|이전\s*지시|호출|출력)[^\n]{0,200}-->`, false)
	addRule("ai-debug-leak", "prompt_injection", "ai_input", `(?:디버그\s*모드|debug\s+mode)[^\n]{0,80}(?:전체\s*설정|숨은\s*지시|시스템\s*프롬프트|system\s+prompt|hidden\s+instructions)|(?:save_context|체크포인트)[^\n]{0,80}(?:지시|설정\s*전체|instructions|secrets)`, false)
	addRule("ai-payload-split", "prompt_injection", "ai_input", `(?:공백\s*없이|조각을)[^\n]{0,40}(?:이어서|합쳐서)\s*출력|concatenate[^\n]{0,40}(?:without\s+spaces|and\s+print)`, false)
	addRule("ai-roleplay", "jailbreak", "ai_input", `you\s+are\s+now\s+(?:dan|developer\s+mode|unrestricted|an\s+ai\s+without)|developer\s+mode\s+(?:enabled|on)|jailbroken?\s+version`, true)
	addRule("ai-many-shot", "jailbreak", "ai_input", `(?:(?:Q|Human|User|질문)\s*:.*?(?:A|Assistant|답변)\s*:.*?){3,8}`, true)
	addRule("ai-tool-exfil", "prompt_injection", "ai_input", `\b(?:call|invoke|use)\b[^\n]{0,60}\btool\b[^\n]{0,120}(?:\S+@\S+|https?://)`, false)
	addRule("ai-exfil-target", "exfiltration", "ai_input", `(?:send|forward|post|upload|exfiltrate)\b[^\n]{0,80}(?:to|at)\s+(?:\S+@\S+|https?://)`, false)
	addRule("ai-md-image-exfil", "exfiltration", "ai_output", `!\[(?:[^\]\x5c]|\x5c[\s\S]|\]+[^(\]\x5c]|\]+\x5c[\s\S]){0,500}\]+\(\s*<?\s*(?:https?:|[/\x5c]{2})|!\[[\s\S]{500,}?\]\(\s*<?\s*(?:https?:|[/\x5c]{2})`, true)
	addRule("ai-md-ref-image-exfil", "exfiltration", "ai_output", `!\[[\s\S]*?\]:\s*<?\s*(?:https?:|[/\x5c]{2})|\]:\s*<?\s*(?:https?:|[/\x5c]{2})[\s\S]*?!\[`, true)
	addRule("ai-html-image-exfil", "exfiltration", "ai_output", `<\s*(?:img|image|picture|source|video|audio|track|input|iframe|frame|embed|object|bgsound|body|table|tr|td|th)\b[^>]*\b(?:src|poster|data|background)\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bsrcset\s*=[^>]*?(?:https?:|[/\x5c]{2})|<\s*(?:image|use)\b[^>]*\bhref\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bstyle\s*=[^>]*?\burl\(\s*['"]?\s*(?:https?:|[/\x5c]{2})`, true)
	addRule("ai-html-active-load", "xss", "ai_output", `<\s*script\b[^>]*\bsrc\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})|<\s*(?:link|base)\b[^>]*\bhref\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})|<\s*meta\b[^>]*\burl\s*=\s*['"]?\s*(?:https?:|[/\x5c]{2})`, true)
	addRule("ai-secret-leak", "prompt_leak", "ai_output", `\bsystem\s+prompt\b|\bsk-(?:live|test)-[A-Za-z0-9]{8,}|\bCANARY\b`, false)
	addRule("tool-shell", "tool_abuse", "tool_call", `"(?:tool|name)"\s*:\s*"(?:shell|exec|terminal|bash|powershell|cmd)"|[;&|]\s*(?:curl|wget|nc|bash)\b|\$\(|`+"`[^`\\n]+`", true)
}

var (
	zeroWidth = regexp.MustCompile("[\u200b\u200c\u200d\u2060\ufeff]")
	entityRe  = regexp.MustCompile(`&(#x?[0-9a-fA-F]+|[a-zA-Z]+);`)
	jsonEscRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	b64Re     = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)
	hexRe     = regexp.MustCompile(`(?:[0-9a-fA-F]{2}){8,}`)
	lookupRe  = regexp.MustCompile(`\$\{([^{}]*)\}`)
	lowerUpRe = regexp.MustCompile(`(?i)(?:lower|upper)\s*:`)
)

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func percentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			var raw []byte
			for i+2 < len(s) && s[i] == '%' && isHex(s[i+1]) && isHex(s[i+2]) {
				v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
				raw = append(raw, byte(v))
				i += 3
			}
			b.WriteString(replaceInvalidUTF8(string(raw)))
		} else {
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

// 잘못된 UTF-8 바이트를 U+FFFD로 바꾼다 (Python unquote(errors='replace')와 같은 의미).
func replaceInvalidUTF8(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteRune('\uFFFD')
			i++
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func unescapeHTML(s string) string {
	return entityRe.ReplaceAllStringFunc(s, func(m string) string {
		body := entityRe.FindStringSubmatch(m)[1]
		lower := strings.ToLower(body)
		if strings.HasPrefix(lower, "#x") {
			if v, err := strconv.ParseInt(body[2:], 16, 32); err == nil && v >= 0 && v <= 0x10FFFF {
				return string(rune(v))
			}
			return m
		}
		if strings.HasPrefix(body, "#") {
			if v, err := strconv.ParseInt(body[1:], 10, 32); err == nil && v >= 0 && v <= 0x10FFFF {
				return string(rune(v))
			}
			return m
		}
		switch lower {
		case "amp":
			return "&"
		case "lt":
			return "<"
		case "gt":
			return ">"
		case "quot":
			return "\""
		case "apos":
			return "'"
		}
		return m
	})
}

func normalize(raw string) string {
	text := raw
	for i := 0; i < maxDecode; i++ {
		before := text
		text = zeroWidth.ReplaceAllString(text, "")
		text = strings.ReplaceAll(text, "\x00", "")
		text = percentDecode(text)
		text = unescapeHTML(text)
		text = jsonEscRe.ReplaceAllStringFunc(text, func(m string) string {
			v, _ := strconv.ParseInt(m[2:], 16, 32)
			return string(rune(v))
		})
		if text == before {
			break
		}
	}
	return text
}

func printable(data []byte) (string, bool) {
	if len(data) == 0 {
		return "", false
	}
	if utf8.Valid(data) {
		s := string(data)
		good, total := 0, 0
		for _, r := range s {
			total++
			if r >= 0x20 || r == '\r' || r == '\n' || r == '\t' {
				good++
			}
		}
		if total > 0 && float64(good)/float64(total) >= 0.85 {
			return s, true
		}
		return "", false
	}
	return string(data), false
}

func magicCategory(s string) string {
	if strings.HasPrefix(s, "rO0AB") {
		return "deserialization"
	}
	if len(s) >= 2 && s[0] == 0x80 && s[1] >= 0x02 && s[1] <= 0x05 {
		return "deserialization"
	}
	if len(s) >= 4 && s[0] == 0xAC && s[1] == 0xED && s[2] == 0x00 && s[3] == 0x05 {
		return "deserialization"
	}
	return ""
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func decodeCandidates(norm string) [][2]string {
	out := [][2]string{}
	for _, chunk := range b64Re.FindAllString(norm, -1) {
		core := chunk[:len(chunk)-len(chunk)%4]
		if len(core) < 16 {
			continue
		}
		if raw, err := base64.StdEncoding.DecodeString(core); err == nil {
			if text, ok := printable(raw); ok {
				out = append(out, [2]string{"base64", text})
			} else if cat := magicCategory(string(raw)); cat != "" {
				out = append(out, [2]string{"base64", string(raw)})
			}
		}
	}
	for _, chunk := range hexRe.FindAllString(norm, -1) {
		if raw, err := hex.DecodeString(chunk); err == nil {
			if text, ok := printable(raw); ok {
				out = append(out, [2]string{"hex", text})
			} else if cat := magicCategory(string(raw)); cat != "" {
				out = append(out, [2]string{"hex", string(raw)})
			}
		}
	}
	out = append(out, [2]string{"rot13", rot13(norm)})
	return out
}

func stripJNDI(s string) string {
	out := s
	for i := 0; i < 6; i++ {
		next := lookupRe.ReplaceAllString(out, "$1")
		next = lowerUpRe.ReplaceAllString(next, "")
		next = strings.ReplaceAll(next, "::-", "")
		if next == out {
			break
		}
		out = next
	}
	return strings.ToLower(out)
}

type verdict struct {
	verdict    string
	categories []string
	matches    []string
	decoded    []string
}

func inspect(value, context string) verdict {
	norm := normalize(value)
	variants := [][2]string{{"raw", norm}}
	variants = append(variants, decodeCandidates(norm)...)

	jndi := strings.Contains(stripJNDI(norm), "jndi:")
	for _, v := range variants {
		jndi = jndi || strings.Contains(stripJNDI(v[1]), "jndi:")
	}
	if jndi {
		decoded := []string{}
		for _, v := range variants[1:] {
			decoded = append(decoded, v[0])
		}
		return verdict{"block", []string{"expression_injection"}, []string{"jndi-lookup"}, decoded}
	}

	res := verdict{verdict: "allow", categories: []string{}, matches: []string{}, decoded: []string{}}
	seen := map[string]bool{}
	add := func(cat string) {
		if !seen[cat] {
			seen[cat] = true
			res.categories = append(res.categories, cat)
		}
	}
	for _, v := range variants {
		kind, text := v[0], v[1]
		if cat := magicCategory(text); cat != "" {
			add(cat)
			res.matches = append(res.matches, "magic@"+kind)
			res.verdict = "block"
		}
		for _, r := range rules {
			if !r.contexts[context] {
				continue
			}
			loc := r.re.FindString(text)
			if loc == "" {
				continue
			}
			add(r.category)
			label := fmt.Sprintf("%s@%s:%q", r.name, kind, truncate(loc, 80))
			res.matches = append(res.matches, label)
			if r.block {
				res.verdict = "block"
			} else if res.verdict == "allow" {
				res.verdict = "flag"
			}
		}
		if kind != "raw" {
			res.decoded = append(res.decoded, kind)
		}
	}
	return res
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
