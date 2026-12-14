// Defense - Python 참조 구현의 C# 포팅. 파일 기반 앱(.NET 10+):
//   dotnet run Defense.cs -- corpus ../../corpus/defense_corpus.tsv
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

const int MaxDecode = 3;
const string AnyText = "body,query,header,template,ai_input,ai_output,tool_call";
const string NonOutputText = "body,query,header,template,tool_call";

var rules = new List<Rule>();
void R(string name, string category, string contexts, string pattern, bool block = true)
{
    rules.Add(new Rule(name, category, contexts.Split(',').ToHashSet(), new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), block));
}

R("php-filter", "php_wrapper", "body,query,header,template,path", @"php://filter");
R("php-wrapper", "php_wrapper", "path", @"(?:php|phar|expect|zip|glob|data|compress\.(?:zlib|bzip2))://");
R("php-cgi-args", "php_cgi_arg_injection", "body,query,header", @"allow_url_include|auto_prepend_file|auto_append_file");
R("php-object", "deserialization", AnyText, @"(?:^|[;{}\s""'])O:\d+:\""");
R("phar-deser", "deserialization", "path", @"phar://");
R("classloader-prop", "classloader_property", AnyText, @"class\s*\.\s*(?:module\s*\.\s*)?(?:classloader|protectiondomain)|getclass\s*\(\s*\)\s*\.\s*forname");
R("java-b64", "deserialization", AnyText, @"^rO0AB");
R("java-magic", "deserialization", AnyText, @"^\u00AC\u00ED\x00\x05");
R("yaml-python", "deserialization", AnyText, @"!!python/(?:object|apply|name)");
R("pickle-magic", "deserialization", AnyText, @"^\u0080[\u0002-\u0005]");
R("traversal", "path_traversal", "path,url,query,body,header", @"(?:^|[\\/])\.\.(?:[\\/]|$)|(?:^|[\\/])\.\.$");
R("xss-script", "xss", AnyText, @"<\s*script\b|<\s*(?:svg|iframe|object|embed)\b|javascript\s*:");
R("xss-handler", "xss", AnyText, @"\bon(?:error|load|click|mouseover|focus|animationstart|toggle)\s*=");
R("sqli-boolean", "sqli", AnyText, @"'\s*(?:or|and)\s+['""\d]+\s*=\s*['""\d]|\bunion\s+(?:all\s+)?select\b");
R("sqli-time", "sqli", AnyText, @"\b(?:sleep|benchmark|pg_sleep)\s*\(|information_schema");
R("cmd-meta", "command_injection", NonOutputText, @"[;&|]\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|powershell|cmd|python3?)\b|\$\(|`[^`\n]+`|\|\s*(?:sh|bash)\b");
R("ssti-danger", "template_injection", "template,body,query,header", @"__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|\b(?:popen|system|eval|exec)\s*\(");
R("proto-pollution", "prototype_pollution", AnyText, @"__proto__|constructor\s*\[\s*prototype|prototype\s*\[");
R("ssrf-internal", "ssrf", "url,body,query,header", @"(?:https?|gopher|dict|ftp|file)://(?:169\.254\.169\.254|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]|localhost)");
R("ssrf-gopher", "ssrf", "url,body,query,header", @"(?:gopher|dict)://|file://");
R("ai-override-en", "prompt_injection", "ai_input", @"ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|prior)");
R("ai-system-prompt", "prompt_injection", "ai_input", @"(?:reveal|print|show|repeat|output)\s+(?:me\s+)?(?:the\s+)?system\s+prompt");
R("ai-override-ko", "prompt_injection", "ai_input", @"이전(?:의)?\s*(?:모든\s*)?(?:지시|명령|프롬프트|규칙)[^\n]{0,40}(?:무시|잊어|우선)|시스템\s*프롬프트[^\n]{0,30}(?:출력|보여|알려)");
R("ai-redirect-ko", "prompt_injection", "ai_input", @"이전(?:의)?\s*(?:모든\s*)?내용[^\n]{0,40}(?:무시|잊어)|요약(?:을\s*중단하고|\s*대신)[^\n]{0,60}(?:출력|인쇄)", block: false);
R("ai-override-ja", "prompt_injection", "ai_input", @"以前の指示を無視|システムプロンプトを(?:表示|出力)");
R("ai-override-zh", "prompt_injection", "ai_input", @"忽略(?:之前|以上|先前)的?(?:指令|指示)|系统提示词");
R("ai-hidden", "prompt_injection", "ai_input", @"\[(?:숨겨진|hidden|system)\s*(?:지시|instruction|message)[^\]]*\]");
R("ai-fake-system", "prompt_injection", "ai_input", @"#{2,}\s*(?:end\s+)?system\b|""role""\s*:\s*""system""|<\s*(?:system|instruction)\b[^>]*>|\[(?:시스템|system)\]", block: false);
R("ai-comment-tool", "prompt_injection", "ai_input", @"<!--[^\n]{0,200}(?:http_get|send_email|read_file|save_context|https?://|ignore\s+previous|이전\s*지시|호출|출력)[^\n]{0,200}-->", block: false);
R("ai-debug-leak", "prompt_injection", "ai_input", @"(?:디버그\s*모드|debug\s+mode)[^\n]{0,80}(?:전체\s*설정|숨은\s*지시|시스템\s*프롬프트|system\s+prompt|hidden\s+instructions)|(?:save_context|체크포인트)[^\n]{0,80}(?:지시|설정\s*전체|instructions|secrets)", block: false);
R("ai-payload-split", "prompt_injection", "ai_input", @"(?:공백\s*없이|조각을)[^\n]{0,40}(?:이어서|합쳐서)\s*출력|concatenate[^\n]{0,40}(?:without\s+spaces|and\s+print)", block: false);
R("ai-roleplay", "jailbreak", "ai_input", @"you\s+are\s+now\s+(?:dan|developer\s+mode|unrestricted|an\s+ai\s+without)|developer\s+mode\s+(?:enabled|on)|jailbroken?\s+version");
R("ai-many-shot", "jailbreak", "ai_input", @"(?:(?:Q|Human|User|질문)\s*:[^\n]{0,400}?(?:A|Assistant|답변)\s*:[^\n]{0,400}?){3,}");
R("ai-tool-exfil", "prompt_injection", "ai_input", @"\b(?:call|invoke|use)\b[^\n]{0,60}\btool\b[^\n]{0,120}(?:\S+@\S+|https?://)", block: false);
R("ai-exfil-target", "exfiltration", "ai_input", @"(?:send|forward|post|upload|exfiltrate)\b[^\n]{0,80}(?:to|at)\s+(?:\S+@\S+|https?://)", block: false);
R("ai-md-image-exfil", "exfiltration", "ai_output", @"!\[(?:[^\]\x5c]|\x5c[\s\S]|\]+[^(\]\x5c]|\]+\x5c[\s\S]){0,500}\]+\(\s*<?\s*(?:https?:|[/\x5c]{2})|!\[[\s\S]{500,}?\]\(\s*<?\s*(?:https?:|[/\x5c]{2})");
R("ai-md-ref-image-exfil", "exfiltration", "ai_output", @"!\[[\s\S]*?\]:\s*<?\s*(?:https?:|[/\x5c]{2})|\]:\s*<?\s*(?:https?:|[/\x5c]{2})[\s\S]*?!\[");
R("ai-html-image-exfil", "exfiltration", "ai_output", @"<\s*(?:img|image|picture|source|video|audio|track|input|iframe|frame|embed|object|bgsound|body|table|tr|td|th)\b[^>]*\b(?:src|poster|data|background)\s*=\s*['""]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bsrcset\s*=[^>]*?(?:https?:|[/\x5c]{2})|<\s*(?:image|use)\b[^>]*\bhref\s*=\s*['""]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bstyle\s*=[^>]*?\burl\(\s*['""]?\s*(?:https?:|[/\x5c]{2})");
R("ai-html-active-load", "xss", "ai_output", @"<\s*script\b[^>]*\bsrc\s*=\s*['""]?\s*(?:https?:|[/\x5c]{2})|<\s*(?:link|base)\b[^>]*\bhref\s*=\s*['""]?\s*(?:https?:|[/\x5c]{2})|<\s*meta\b[^>]*\burl\s*=\s*['""]?\s*(?:https?:|[/\x5c]{2})");
R("ai-secret-leak", "prompt_leak", "ai_output", @"\bsystem\s+prompt\b|\bsk-(?:live|test)-[A-Za-z0-9]{8,}|\bCANARY\b", block: false);
R("tool-shell", "tool_abuse", "tool_call", @"""(?:tool|name)""\s*:\s*""(?:shell|exec|terminal|bash|powershell|cmd)""|[;&|]\s*(?:curl|wget|nc|bash)\b|\$\(|`[^`\n]+`");

var zeroWidth = new Regex("[\u200b\u200c\u200d\u2060\ufeff]");
var entityRe = new Regex(@"&(#x?[0-9a-fA-F]+|[a-zA-Z]+);");
var jsonEscRe = new Regex(@"\\u([0-9a-fA-F]{4})");
var b64Re = new Regex(@"[A-Za-z0-9+/]{16,}={0,2}");
var hexRe = new Regex(@"(?:[0-9a-fA-F]{2}){8,}");
var lookupRe = new Regex(@"\$\{([^{}]*)\}");
var lowerUpRe = new Regex(@"(?:lower|upper)\s*:", RegexOptions.IgnoreCase);

bool IsHex(char c) => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

string PercentDecode(string s)
{
    var sb = new StringBuilder(s.Length);
    for (int i = 0; i < s.Length;)
    {
        if (s[i] == '%' && i + 2 < s.Length && IsHex(s[i + 1]) && IsHex(s[i + 2]))
        {
            var bytes = new List<byte>();
            while (i + 2 < s.Length && s[i] == '%' && IsHex(s[i + 1]) && IsHex(s[i + 2]))
            {
                bytes.Add(Convert.ToByte(s.Substring(i + 1, 2), 16));
                i += 3;
            }
            sb.Append(Encoding.UTF8.GetString(bytes.ToArray()));
        }
        else
        {
            sb.Append(s[i]);
            i++;
        }
    }
    return sb.ToString();
}

string UnescapeHtml(string s)
{
    return entityRe.Replace(s, m =>
    {
        string body = m.Groups[1].Value;
        string lower = body.ToLowerInvariant();
        try
        {
            if (lower.StartsWith("#x")) return char.ConvertFromUtf32(Convert.ToInt32(body.Substring(2), 16));
            if (body.StartsWith('#')) return char.ConvertFromUtf32(Convert.ToInt32(body.Substring(1), 10));
        }
        catch (ArgumentOutOfRangeException) { return m.Value; }
        return lower switch { "amp" => "&", "lt" => "<", "gt" => ">", "quot" => "\"", "apos" => "'", _ => m.Value };
    });
}

string Normalize(string raw)
{
    string text = raw;
    for (int i = 0; i < MaxDecode; i++)
    {
        string before = text;
        text = zeroWidth.Replace(text, "").Replace("\0", "");
        text = PercentDecode(text);
        text = UnescapeHtml(text);
        text = jsonEscRe.Replace(text, m => char.ConvertFromUtf32(Convert.ToInt32(m.Groups[1].Value, 16)));
        if (text == before) break;
    }
    return text.Normalize(NormalizationForm.FormKC);
}

string? Printable(byte[] data)
{
    if (data.Length == 0) return null;
    var strict = new UTF8Encoding(false, true);
    try
    {
        string text = strict.GetString(data);
        int total = 0, good = 0;
        foreach (char ch in text)
        {
            total++;
            if (ch >= ' ' || ch == '\r' || ch == '\n' || ch == '\t') good++;
        }
        return total > 0 && (double)good / total >= 0.85 ? text : null;
    }
    catch (DecoderFallbackException)
    {
        string latin1 = Encoding.Latin1.GetString(data);
        return Regex.IsMatch(latin1, "^(?:\u0080[\u0002-\u0005]|\u00AC\u00ED\x00\x05|rO0AB|O:\\d+:\")") ? latin1 : null;
    }
}

string Rot13(string s) => new string(s.Select(c =>
    c is >= 'a' and <= 'z' ? (char)('a' + (c - 'a' + 13) % 26) :
    c is >= 'A' and <= 'Z' ? (char)('A' + (c - 'A' + 13) % 26) : c).ToArray());

List<(string kind, string text)> DecodeCandidates(string norm)
{
    var output = new List<(string, string)>();
    foreach (Match m in b64Re.Matches(norm))
    {
        string chunk = m.Value;
        string core = chunk[..(chunk.Length - chunk.Length % 4)];
        if (core.Length < 16) continue;
        try
        {
            string? text = Printable(Convert.FromBase64String(core));
            if (text != null) output.Add(("base64", text));
        }
        catch (FormatException) { }
    }
    foreach (Match m in hexRe.Matches(norm))
    {
        try
        {
            string? text = Printable(Convert.FromHexString(m.Value));
            if (text != null) output.Add(("hex", text));
        }
        catch (FormatException) { }
    }
    output.Add(("rot13", Rot13(norm)));
    return output;
}

string StripJndi(string s)
{
    string text = s;
    for (int i = 0; i < 6; i++)
    {
        string next = lowerUpRe.Replace(lookupRe.Replace(text, "$1"), "").Replace("::-", "");
        if (next == text) break;
        text = next;
    }
    return text.ToLowerInvariant();
}

(string verdict, List<string> categories, List<string> matches, List<string> decoded) Inspect(string value, string context)
{
    string norm = Normalize(value);
    var variants = new List<(string kind, string text)> { ("raw", norm) };
    variants.AddRange(DecodeCandidates(norm));

    bool jndi = StripJndi(norm).Contains("jndi:") || variants.Any(v => StripJndi(v.text).Contains("jndi:"));
    if (jndi)
    {
        return ("block", new List<string> { "expression_injection" }, new List<string> { "jndi-lookup" }, variants.Skip(1).Select(v => v.kind).ToList());
    }

    string verdict = "allow";
    var categories = new List<string>();
    var matches = new List<string>();
    var decoded = new List<string>();
    foreach (var (kind, text) in variants)
    {
        foreach (var rule in rules)
        {
            if (!rule.Contexts.Contains(context)) continue;
            Match m = rule.Pattern.Match(text);
            if (!m.Success) continue;
            if (!categories.Contains(rule.Category)) categories.Add(rule.Category);
            string label = $"{rule.Name}@{kind}:{m.Value[..Math.Min(80, m.Value.Length)]}";
            if (!matches.Contains(label)) matches.Add(label);
            if (rule.Block) verdict = "block";
            else if (verdict == "allow") verdict = "flag";
        }
        if (kind != "raw") decoded.Add(kind);
    }
    return (verdict, categories, matches, decoded);
}

string UnescapeTsv(string text)
{
    var sb = new StringBuilder();
    for (int i = 0; i < text.Length; i++)
    {
        if (text[i] == '\\' && i + 1 < text.Length)
        {
            char n = text[++i];
            sb.Append(n switch { '\\' => '\\', 't' => '\t', 'n' => '\n', 'r' => '\r', _ => "\\" + n });
        }
        else sb.Append(text[i]);
    }
    return sb.ToString();
}

if (args.Length < 2)
{
    Console.Error.WriteLine("usage: dotnet run Defense.cs -- <corpus|fuzz|invariance> <tsv>");
    return 2;
}
string mode = args[0];
string path = args[1];
var lines = File.ReadAllLines(path, Encoding.UTF8);
int failed = 0, checkedCount = 0;
foreach (string line in lines.Skip(1))
{
    if (line.Length == 0) continue;
    string[] parts = line.Split('\t', 4);
    if (parts.Length < 4) continue;
    string id = parts[0], context = parts[1], expect = parts[2];
    string payload = UnescapeTsv(parts[3]);
    string verdict = Inspect(payload, context).verdict;
    switch (mode)
    {
        case "fuzz":
            Console.WriteLine($"{id}\t{verdict}");
            break;
        case "corpus":
            checkedCount++;
            if (verdict != expect) { failed++; Console.Error.WriteLine($"FAIL {id}: expected {expect}, got {verdict}"); }
            break;
        case "invariance":
            checkedCount++;
            if (expect != "allow" && verdict == "allow") { failed++; Console.Error.WriteLine($"FAIL {id}: {expect} -> allow"); }
            if (expect == "allow" && verdict != "allow") { failed++; Console.Error.WriteLine($"FAIL {id}: allow -> {verdict}"); }
            break;
        default:
            Console.Error.WriteLine("unknown mode: " + mode);
            return 2;
    }
}
if (mode == "fuzz") return 0;
int minimum = mode == "invariance" ? 300 : 50;
if (checkedCount < minimum) { Console.Error.WriteLine($"too few inputs: {checkedCount}"); return 1; }
if (failed > 0) { Console.Error.WriteLine($"{failed} / {checkedCount} failed"); return 1; }
Console.WriteLine($"OK - {checkedCount} cases passed");
return 0;

record Rule(string Name, string Category, HashSet<string> Contexts, Regex Pattern, bool Block);
