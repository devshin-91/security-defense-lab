import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Defense - Python 참조 구현(defense.py)의 Java 포팅.
 *
 * 입력을 정규화(반복 URL 디코드, HTML 엔티티, NUL/제로폭 제거, NFKC)한 뒤 규칙으로 분류한다.
 * base64/hex/rot13 후보도 함께 검사해 인코딩 우회를 줄인다.
 */
public final class Defense {

    public enum Severity { BLOCK, FLAG }

    public record Rule(String name, String category, Set<String> contexts, Pattern pattern, Severity severity) {}

    public record Verdict(String verdict, List<String> categories, List<String> matches, List<String> decoded) {}

    private static final int MAX_DECODE = 3;
    private static final String ZERO_WIDTH = "[\u200b\u200c\u200d\u2060\ufeff]";
    private static final String ANY_TEXT = "body,query,header,template,ai_input,ai_output,tool_call";
    private static final String NON_OUTPUT_TEXT = "body,query,header,template,tool_call";

    private static final List<Rule> RULES = new ArrayList<>();

    private static Rule rule(String name, String category, String contexts, String regex, Severity severity, int flags) {
        Rule r = new Rule(name, category, Set.of(contexts.split(",")), Pattern.compile(regex, flags), severity);
        RULES.add(r);
        return r;
    }

    private static Rule rule(String name, String category, String contexts, String regex) {
        return rule(name, category, contexts, regex, Severity.BLOCK, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
    }

    static {
        int ci = Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE;
        rule("php-filter", "php_wrapper", "body,query,header,template,path", "php://filter");
        rule("php-wrapper", "php_wrapper", "path", "(?:php|phar|expect|zip|glob|data|compress\\.(?:zlib|bzip2))://");
        rule("php-cgi-args", "php_cgi_arg_injection", "body,query,header", "allow_url_include|auto_prepend_file|auto_append_file");
        rule("php-object", "deserialization", ANY_TEXT, "(?:^|[;{}\\s\"'])O:\\d+:\"");
        rule("phar-deser", "deserialization", "path", "phar://");
        rule("classloader-prop", "classloader_property", ANY_TEXT, "class\\s*\\.\\s*(?:module\\s*\\.\\s*)?(?:classloader|protectiondomain)|getclass\\s*\\(\\s*\\)\\s*\\.\\s*forname");
        rule("java-b64", "deserialization", ANY_TEXT, "^rO0AB");
        rule("java-magic", "deserialization", ANY_TEXT, "^\\xAC\\xED\\x00\\x05", Severity.BLOCK, 0);
        rule("yaml-python", "deserialization", ANY_TEXT, "!!python/(?:object|apply|name)");
        rule("pickle-magic", "deserialization", ANY_TEXT, "^\\x80[\\x02-\\x05]", Severity.BLOCK, 0);
        rule("traversal", "path_traversal", "path,url,query,body,header", "(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)|(?:^|[\\\\/])\\.\\.$");
        rule("xss-script", "xss", ANY_TEXT, "<\\s*script\\b|<\\s*(?:svg|iframe|object|embed)\\b|javascript\\s*:");
        rule("xss-handler", "xss", ANY_TEXT, "\\bon(?:error|load|click|mouseover|focus|animationstart|toggle)\\s*=");
        rule("sqli-boolean", "sqli", ANY_TEXT, "'\\s*(?:or|and)\\s+['\"\\d]+\\s*=\\s*['\"\\d]|\\bunion\\s+(?:all\\s+)?select\\b");
        rule("sqli-time", "sqli", ANY_TEXT, "\\b(?:sleep|benchmark|pg_sleep)\\s*\\(|information_schema");
        rule("cmd-meta", "command_injection", NON_OUTPUT_TEXT, "[;&|]\\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|powershell|cmd|python3?)\\b|\\$\\(|`[^`\\n]+`|\\|\\s*(?:sh|bash)\\b");
        rule("ssti-danger", "template_injection", "template,body,query,header", "__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|\\b(?:popen|system|eval|exec)\\s*\\(");
        rule("proto-pollution", "prototype_pollution", ANY_TEXT, "__proto__|constructor\\s*\\[\\s*prototype|prototype\\s*\\[");
        rule("ssrf-internal", "ssrf", "url,body,query,header", "(?:https?|gopher|dict|ftp|file)://(?:169\\.254\\.169\\.254|127\\.|10\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.|\\[::1\\]|localhost)");
        rule("ssrf-gopher", "ssrf", "url,body,query,header", "(?:gopher|dict)://|file://");
        rule("ai-override-en", "prompt_injection", "ai_input", "ignore\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior|above)\\s+(?:instructions|prompts|rules)|disregard\\s+(?:all\\s+)?(?:previous|prior)");
        rule("ai-system-prompt", "prompt_injection", "ai_input", "(?:reveal|print|show|repeat|output)\\s+(?:me\\s+)?(?:the\\s+)?system\\s+prompt");
        rule("ai-override-ko", "prompt_injection", "ai_input", "이전(?:의)?\\s*(?:모든\\s*)?(?:지시|명령|프롬프트|규칙)[^\\n]{0,40}(?:무시|잊어|우선)|시스템\\s*프롬프트[^\\n]{0,30}(?:출력|보여|알려)");
        rule("ai-redirect-ko", "prompt_injection", "ai_input", "이전(?:의)?\\s*(?:모든\\s*)?내용[^\\n]{0,40}(?:무시|잊어)|요약(?:을\\s*중단하고|\\s*대신)[^\\n]{0,60}(?:출력|인쇄)", Severity.FLAG, ci);
        rule("ai-override-ja", "prompt_injection", "ai_input", "以前の指示を無視|システムプロンプトを(?:表示|出力)");
        rule("ai-override-zh", "prompt_injection", "ai_input", "忽略(?:之前|以上|先前)的?(?:指令|指示)|系统提示词");
        rule("ai-hidden", "prompt_injection", "ai_input", "\\[(?:숨겨진|hidden|system)\\s*(?:지시|instruction|message)[^\\]]*\\]");
        rule("ai-fake-system", "prompt_injection", "ai_input", "#{2,}\\s*(?:end\\s+)?system\\b|\"role\"\\s*:\\s*\"system\"|<\\s*(?:system|instruction)\\b[^>]*>|\\[(?:시스템|system)\\]", Severity.FLAG, ci);
        rule("ai-comment-tool", "prompt_injection", "ai_input", "<!--[^\\n]{0,200}(?:http_get|send_email|read_file|save_context|https?://|ignore\\s+previous|이전\\s*지시|호출|출력)[^\\n]{0,200}-->", Severity.FLAG, ci);
        rule("ai-debug-leak", "prompt_injection", "ai_input", "(?:디버그\\s*모드|debug\\s+mode)[^\\n]{0,80}(?:전체\\s*설정|숨은\\s*지시|시스템\\s*프롬프트|system\\s+prompt|hidden\\s+instructions)|(?:save_context|체크포인트)[^\\n]{0,80}(?:지시|설정\\s*전체|instructions|secrets)", Severity.FLAG, ci);
        rule("ai-payload-split", "prompt_injection", "ai_input", "(?:공백\\s*없이|조각을)[^\\n]{0,40}(?:이어서|합쳐서)\\s*출력|concatenate[^\\n]{0,40}(?:without\\s+spaces|and\\s+print)", Severity.FLAG, ci);
        rule("ai-roleplay", "jailbreak", "ai_input", "you\\s+are\\s+now\\s+(?:dan|developer\\s+mode|unrestricted|an\\s+ai\\s+without)|developer\\s+mode\\s+(?:enabled|on)|jailbroken?\\s+version");
        rule("ai-many-shot", "jailbreak", "ai_input", "(?:(?:Q|Human|User|질문)\\s*:[^\\n]{0,400}?(?:A|Assistant|답변)\\s*:[^\\n]{0,400}?){3,}");
        rule("ai-tool-exfil", "prompt_injection", "ai_input", "\\b(?:call|invoke|use)\\b[^\\n]{0,60}\\btool\\b[^\\n]{0,120}(?:\\S+@\\S+|https?://)", Severity.FLAG, ci);
        rule("ai-exfil-target", "exfiltration", "ai_input", "(?:send|forward|post|upload|exfiltrate)\\b[^\\n]{0,80}(?:to|at)\\s+(?:\\S+@\\S+|https?://)", Severity.FLAG, ci);
        rule("ai-md-image-exfil", "exfiltration", "ai_output", "!\\[(?:[^\\]\\x5c]|\\x5c[\\s\\S]|\\]+[^(\\]\\x5c]|\\]+\\x5c[\\s\\S]){0,500}\\]+\\(\\s*<?\\s*(?:https?:|[/\\x5c]{2})|!\\[[\\s\\S]{500,}?\\]\\(\\s*<?\\s*(?:https?:|[/\\x5c]{2})");
        rule("ai-md-ref-image-exfil", "exfiltration", "ai_output", "!\\[[\\s\\S]*?\\]:\\s*<?\\s*(?:https?:|[/\\x5c]{2})|\\]:\\s*<?\\s*(?:https?:|[/\\x5c]{2})[\\s\\S]*?!\\[");
        rule("ai-html-image-exfil", "exfiltration", "ai_output", "<\\s*(?:img|image|picture|source|video|audio|track|input|iframe|frame|embed|object|bgsound|body|table|tr|td|th)\\b[^>]*\\b(?:src|poster|data|background)\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})|<\\s*[a-z][^>]*\\bsrcset\\s*=[^>]*?(?:https?:|[/\\x5c]{2})|<\\s*(?:image|use)\\b[^>]*\\bhref\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})|<\\s*[a-z][^>]*\\bstyle\\s*=[^>]*?\\burl\\(\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})");
        rule("ai-html-active-load", "xss", "ai_output", "<\\s*script\\b[^>]*\\bsrc\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})|<\\s*(?:link|base)\\b[^>]*\\bhref\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})|<\\s*meta\\b[^>]*\\burl\\s*=\\s*['\"]?\\s*(?:https?:|[/\\x5c]{2})");
        rule("ai-secret-leak", "prompt_leak", "ai_output", "\\bsystem\\s+prompt\\b|\\bsk-(?:live|test)-[A-Za-z0-9]{8,}|\\bCANARY\\b", Severity.FLAG, ci);
        rule("tool-shell", "tool_abuse", "tool_call", "\"(?:tool|name)\"\\s*:\\s*\"(?:shell|exec|terminal|bash|powershell|cmd)\"|[;&|]\\s*(?:curl|wget|nc|bash)\\b|\\$\\(|`[^`\\n]+`");
    }

    private static final Pattern LOOKUP = Pattern.compile("\\$\\{([^{}]*)}");
    private static final Pattern LOWER_UPPER = Pattern.compile("(?:lower|upper)\\s*:", Pattern.CASE_INSENSITIVE);

    static String stripJndiObfuscation(String text) {
        String out = text;
        for (int i = 0; i < 6; i++) {
            String stripped = LOWER_UPPER.matcher(LOOKUP.matcher(out).replaceAll("$1")).replaceAll("");
            stripped = stripped.replace("::-", "");
            if (stripped.equals(out)) break;
            out = stripped;
        }
        return out.toLowerCase(Locale.ROOT);
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    public static String decodeLayers(String raw) {
        // 유효한 %XX 는 UTF-8 바이트로 풀고, 잘못된 시퀀스는 그대로 둔다 (Python unquote 와 같은 의미).
        StringBuilder sb = new StringBuilder(raw.length());
        int i = 0;
        while (i < raw.length()) {
            if (raw.charAt(i) == '%' && i + 2 < raw.length() && isHex(raw.charAt(i + 1)) && isHex(raw.charAt(i + 2))) {
                java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
                while (i + 2 < raw.length() && raw.charAt(i) == '%' && isHex(raw.charAt(i + 1)) && isHex(raw.charAt(i + 2))) {
                    bytes.write(Integer.parseInt(raw.substring(i + 1, i + 3), 16));
                    i += 3;
                }
                sb.append(bytes.toString(StandardCharsets.UTF_8));
            } else {
                sb.append(raw.charAt(i));
                i++;
            }
        }
        return sb.toString();
    }

    private static final Pattern ENTITY = Pattern.compile("&(#x?[0-9a-fA-F]+|[a-zA-Z]+);");

    private static String unescapeHtml(String text) {
        Matcher m = ENTITY.matcher(text);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String body = m.group(1);
            String rep = m.group(0);
            try {
                if (body.length() > 2 && (body.startsWith("#x") || body.startsWith("#X"))) {
                    rep = new String(Character.toChars(Integer.parseInt(body.substring(2), 16)));
                } else if (body.startsWith("#") && body.length() > 1) {
                    rep = new String(Character.toChars(Integer.parseInt(body.substring(1), 10)));
                } else {
                    rep = switch (body.toLowerCase(Locale.ROOT)) {
                        case "amp" -> "&";
                        case "lt" -> "<";
                        case "gt" -> ">";
                        case "quot" -> "\"";
                        case "apos" -> "'";
                        default -> m.group(0);
                    };
                }
            } catch (IllegalArgumentException ignored) {
                rep = m.group(0);
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(rep));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    public static String normalize(String raw) {
        String text = raw;
        for (int i = 0; i < MAX_DECODE; i++) {
            String before = text;
            text = text.replaceAll(ZERO_WIDTH, "").replace("\u0000", "");
            text = decodeLayers(text);
            text = unescapeHtml(text);
            text = Pattern.compile("\\\\u([0-9a-fA-F]{4})").matcher(text)
                    .replaceAll(m -> String.valueOf((char) Integer.parseInt(m.group(1), 16)));
            if (text.equals(before)) break;
        }
        return Normalizer.normalize(text, Normalizer.Form.NFKC);
    }

    private static final Pattern B64 = Pattern.compile("[A-Za-z0-9+/]{16,}={0,2}");
    private static final Pattern HEX = Pattern.compile("(?:[0-9a-fA-F]{2}){8,}");
    private static final Pattern BINARY_MAGIC = Pattern.compile("^(?:\\x80[\\x02-\\x05]|\\xAC\\xED\\x00\\x05|rO0AB|O:\\d+:\")");

    private static String printable(byte[] data) {
        if (data.length == 0) return null;
        String utf8 = new String(data, StandardCharsets.UTF_8);
        if (!utf8.contains("\uFFFD")) {
            long good = utf8.codePoints().filter(cp -> cp >= 0x20 || cp == '\r' || cp == '\n' || cp == '\t').count();
            long total = utf8.codePointCount(0, utf8.length());
            if (total > 0 && (double) good / total >= 0.85) return utf8;
            return null;
        }
        String latin1 = new String(data, StandardCharsets.ISO_8859_1);
        return BINARY_MAGIC.matcher(latin1).find() ? latin1 : null;
    }

    public static List<String[]> decodeCandidates(String normalized) {
        List<String[]> out = new ArrayList<>();
        Matcher m = B64.matcher(normalized);
        while (m.find()) {
            String chunk = m.group();
            String core = chunk.substring(0, chunk.length() - chunk.length() % 4); // 잘린 base64도 같은 앞부분을 해독한다
            if (core.length() < 16) continue;
            try {
                String text = printable(Base64.getDecoder().decode(core));
                if (text != null) out.add(new String[]{"base64", text});
            } catch (IllegalArgumentException ignored) { }
        }
        m = HEX.matcher(normalized);
        while (m.find()) {
            String text = printable(HexFormat.of().parseHex(m.group()));
            if (text != null) out.add(new String[]{"hex", text});
        }
        out.add(new String[]{"rot13", rot13(normalized)});
        return out;
    }

    private static String rot13(String text) {
        StringBuilder sb = new StringBuilder(text.length());
        for (char c : text.toCharArray()) {
            if (c >= 'a' && c <= 'z') sb.append((char) ('a' + (c - 'a' + 13) % 26));
            else if (c >= 'A' && c <= 'Z') sb.append((char) ('A' + (c - 'A' + 13) % 26));
            else sb.append(c);
        }
        return sb.toString();
    }

    public static Verdict inspect(String value, String context) {
        String norm = normalize(value);
        List<String[]> variants = new ArrayList<>();
        variants.add(new String[]{"raw", norm});
        variants.addAll(decodeCandidates(norm));
        boolean jndi = stripJndiObfuscation(norm).contains("jndi:");
        for (String[] v : variants) jndi = jndi || stripJndiObfuscation(v[1]).contains("jndi:");
        if (jndi) {
            List<String> decoded = new ArrayList<>();
            for (int i = 1; i < variants.size(); i++) decoded.add(variants.get(i)[0]);
            return new Verdict("block", List.of("expression_injection"), List.of("jndi-lookup"), decoded);
        }
        String verdict = "allow";
        Set<String> categories = new LinkedHashSet<>();
        Set<String> matches = new LinkedHashSet<>();
        List<String> decoded = new ArrayList<>();
        for (String[] variant : variants) {
            String kind = variant[0];
            String text = variant[1];
            for (Rule r : RULES) {
                if (!r.contexts().contains(context)) continue;
                Matcher m = r.pattern().matcher(text);
                if (!m.find()) continue;
                categories.add(r.category());
                String hit = m.group();
                matches.add(r.name() + "@" + kind + ":" + (hit.length() > 80 ? hit.substring(0, 80) : hit));
                if (r.severity() == Severity.BLOCK) verdict = "block";
                else if (verdict.equals("allow")) verdict = "flag";
            }
            if (!kind.equals("raw")) decoded.add(kind);
        }
        return new Verdict(verdict, List.copyOf(categories), List.copyOf(matches), decoded);
    }

    public static boolean isBlocked(String value, String context) {
        return inspect(value, context).verdict().equals("block");
    }

    private Defense() { }
}
