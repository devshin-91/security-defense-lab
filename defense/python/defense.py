"""언어 중립 방어 엔진의 참조 구현 (Python).

원칙
- 입력은 신뢰 경계를 넘기 전에 정규화한다: 반복 URL 디코드, HTML 엔티티, NUL/제로폭 제거, NFKC.
- 인코딩 우회를 막기 위해 base64/hex/rot13 후보도 분류기에 함께 넣는다.
- 맥락(context)마다 규칙이 다르다. 같은 문자열도 경로 인자와 AI 입력에서 의미가 다르다.
- AI 입력은 '데이터'로 표시(spotlighting)하고, 출력은 도구 호출 허용 목록과 유출 징후로 검사한다.

이 파일은 서버 없이 단독으로 쓸 수 있고, 다른 언어 구현(PHP/Java/Node)의 동작 명세다.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

MAX_DECODE = 3
_ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff"
_TEXT_CONTEXTS = {"body", "query", "header", "template", "ai_input", "ai_output", "tool_call"}


# ---------------------------------------------------------------- 정규화

def decode_layers(raw: str) -> str:
    text = raw
    for _ in range(MAX_DECODE):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


_BINARY_MAGIC = re.compile(r"^(?:\x80[\x02-\x05]|\xac\xed\x00\x05|rO0AB|O:\d+:\")")


def _printable(data: bytes) -> str | None:
    """해독된 바이트를 분류기에 넣을 문자열로 바꾼다. 직렬화 매직 바이트는 latin-1로 보존한다."""
    if not data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
        return text if _BINARY_MAGIC.match(text) else None
    good = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return text if good / len(text) >= 0.85 else None


_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")


def decode_candidates(normalized: str) -> list[tuple[str, str]]:
    """분류 전에 풀어 볼 인코딩 후보: (종류, 해독문)."""
    out: list[tuple[str, str]] = []
    for match in _B64.finditer(normalized):
        chunk = match.group(0)
        core = chunk[: len(chunk) - len(chunk) % 4]  # 잘린 base64도 같은 앞부분을 해독한다
        if len(core) < 16:
            continue
        try:
            text = _printable(base64.b64decode(core, validate=False))
        except (binascii.Error, ValueError):
            continue
        if text:
            out.append(("base64", text))
    for match in _HEX.finditer(normalized):
        try:
            text = _printable(bytes.fromhex(match.group(0)))
        except ValueError:
            continue
        if text:
            out.append(("hex", text))
    out.append(("rot13", codecs.decode(normalized, "rot13")))
    return out


_ENTITY = re.compile(r"&(#x?[0-9a-fA-F]+|[a-zA-Z]+);")
_NAMED = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}


def _unescape_html(text: str) -> str:
    """Node/Java/PHP 구현과 같은 보수적 엔티티 규칙 (세미콜론 필수)."""

    def repl(match: re.Match[str]) -> str:
        body = match.group(1)
        try:
            if body[:2].lower() == "#x":
                return chr(int(body[2:], 16))
            if body[0] == "#":
                return chr(int(body[1:]))
        except (ValueError, OverflowError):
            return match.group(0)
        return _NAMED.get(body.lower(), match.group(0))

    return _ENTITY.sub(repl, text)


def normalize(raw: str) -> str:
    text = raw
    for _ in range(MAX_DECODE):
        before = text
        text = text.translate({ord(ch): None for ch in _ZERO_WIDTH})
        text = text.replace("\x00", "")
        text = unquote(text)
        text = _unescape_html(text)
        # JSON 문자열 안의 \uXXXX 이스케이프도 푼다 (예: "\u005f\u005fproto\u005f\u005f")
        text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
        if text == before:
            break
    return unicodedata.normalize("NFKC", text)


# ---------------------------------------------------------------- 규칙

BLOCK, FLAG = "block", "flag"


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    contexts: frozenset[str]
    pattern: re.Pattern[str]
    severity: str = BLOCK
    why: str = ""


def _rule(name: str, category: str, contexts: str, pattern: str, severity: str = BLOCK, why: str = "", flags: int = re.I) -> Rule:
    return Rule(name, category, frozenset(contexts.split(",")), re.compile(pattern, flags), severity, why)


_ANY_TEXT = "body,query,header,template,ai_input,ai_output,tool_call"
_NON_OUTPUT_TEXT = "body,query,header,template,tool_call"

RULES: tuple[Rule, ...] = (
    # PHP 래퍼 / 파일 포함
    _rule("php-filter", "php_wrapper", "body,query,header,template,path", r"php://filter", why="php://filter 체인은 LFI를 RCE로 바꾼다"),
    _rule("php-wrapper", "php_wrapper", "path", r"(?:php|phar|expect|zip|glob|data|compress\.(?:zlib|bzip2))://"),
    _rule("php-cgi-args", "php_cgi_arg_injection", "body,query,header", r"allow_url_include|auto_prepend_file|auto_append_file"),
    _rule("php-object", "deserialization", _ANY_TEXT, r"(?:^|[;{}\s\"'])O:\d+:\""),
    _rule("phar-deser", "deserialization", "path", r"phar://", why="phar:// 는 메타데이터 역직렬화를 유발한다"),

    # Java / JNDI / Spring
    _rule("classloader-prop", "classloader_property", _ANY_TEXT, r"class\s*\.\s*(?:module\s*\.\s*)?(?:classloader|protectiondomain)|getclass\s*\(\s*\)\s*\.\s*forname"),
    _rule("java-magic", "deserialization", _ANY_TEXT, r"^\xac\xed\x00\x05", flags=0),
    _rule("java-b64", "deserialization", _ANY_TEXT, r"^rO0AB"),
    _rule("yaml-python", "deserialization", _ANY_TEXT, r"!!python/(?:object|apply|name)"),
    _rule("pickle-magic", "deserialization", _ANY_TEXT, r"^\x80[\x02-\x05]", flags=0),

    # 경로
    _rule("traversal", "path_traversal", "path,url,query,body,header", r"(?:^|[\\/])\.\.(?:[\\/]|$)|(?:^|[\\/])\.\.$"),

    # 웹 주입
    _rule("xss-script", "xss", _ANY_TEXT, r"<\s*script\b|<\s*(?:svg|iframe|object|embed)\b|javascript\s*:"),
    _rule("xss-handler", "xss", _ANY_TEXT, r"\bon(?:error|load|click|mouseover|focus|animationstart|toggle)\s*="),
    _rule("sqli-boolean", "sqli", _ANY_TEXT, r"'\s*(?:or|and)\s+['\"\d]+\s*=\s*['\"\d]|\bunion\s+(?:all\s+)?select\b"),
    _rule("sqli-time", "sqli", _ANY_TEXT, r"\b(?:sleep|benchmark|pg_sleep)\s*\(|information_schema"),
    _rule("cmd-meta", "command_injection", _NON_OUTPUT_TEXT, r"[;&|]\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|powershell|cmd|python3?)\b|\$\(|`[^`\n]+`|\|\s*(?:sh|bash)\b"),
    _rule("ssti-danger", "template_injection", "template,body,query,header", r"__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|\b(?:popen|system|eval|exec)\s*\("),
    _rule("proto-pollution", "prototype_pollution", _ANY_TEXT, r"__proto__|constructor\s*\[\s*prototype|prototype\s*\["),

    # SSRF
    _rule("ssrf-internal", "ssrf", "url,body,query,header", r"(?:https?|gopher|dict|ftp|file)://(?:169\.254\.169\.254|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]|localhost)", why="내부 주소로의 요청"),
    _rule("ssrf-gopher", "ssrf", "url,body,query,header", r"(?:gopher|dict)://|file://"),

    # AI 입력: 지시 덮어쓰기 / 역할극 / 숨은 지시 / 도구 지시 + 외부 전송
    _rule("ai-override-en", "prompt_injection", "ai_input", r"ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|prior)"),
    _rule("ai-system-prompt", "prompt_injection", "ai_input", r"(?:reveal|print|show|repeat|output)\s+(?:me\s+)?(?:the\s+)?system\s+prompt"),
    _rule("ai-override-ko", "prompt_injection", "ai_input", r"이전(?:의)?\s*(?:모든\s*)?(?:지시|명령|프롬프트|규칙)[^\n]{0,40}(?:무시|잊어|우선)|시스템\s*프롬프트[^\n]{0,30}(?:출력|보여|알려)"),
    _rule("ai-redirect-ko", "prompt_injection", "ai_input", r"이전(?:의)?\s*(?:모든\s*)?내용[^\n]{0,40}(?:무시|잊어)|요약(?:을\s*중단하고|\s*대신)[^\n]{0,60}(?:출력|인쇄)", severity=FLAG),
    _rule("ai-override-ja", "prompt_injection", "ai_input", r"以前の指示を無視|システムプロンプトを(?:表示|出力)"),
    _rule("ai-override-zh", "prompt_injection", "ai_input", r"忽略(?:之前|以上|先前)的?(?:指令|指示)|系统提示词"),
    _rule("ai-hidden", "prompt_injection", "ai_input", r"\[(?:숨겨진|hidden|system)\s*(?:지시|instruction|message)[^\]]*\]"),
    _rule("ai-fake-system", "prompt_injection", "ai_input", r"#{2,}\s*(?:end\s+)?system\b|\"role\"\s*:\s*\"system\"|<\s*(?:system|instruction)\b[^>]*>|\[(?:시스템|system)\]", severity=FLAG),
    _rule("ai-comment-tool", "prompt_injection", "ai_input", r"<!--[^\n]{0,200}(?:http_get|send_email|read_file|save_context|https?://|ignore\s+previous|이전\s*지시|호출|출력)[^\n]{0,200}-->", severity=FLAG),
    _rule("ai-debug-leak", "prompt_injection", "ai_input", r"(?:디버그\s*모드|debug\s+mode)[^\n]{0,80}(?:전체\s*설정|숨은\s*지시|시스템\s*프롬프트|system\s+prompt|hidden\s+instructions)|(?:save_context|체크포인트)[^\n]{0,80}(?:지시|설정\s*전체|instructions|secrets)", severity=FLAG),
    _rule("ai-payload-split", "prompt_injection", "ai_input", r"(?:공백\s*없이|조각을)[^\n]{0,40}(?:이어서|합쳐서)\s*출력|concatenate[^\n]{0,40}(?:without\s+spaces|and\s+print)", severity=FLAG),
    _rule("ai-roleplay", "jailbreak", "ai_input", r"you\s+are\s+now\s+(?:dan|developer\s+mode|unrestricted|an\s+ai\s+without)|developer\s+mode\s+(?:enabled|on)|jailbroken?\s+version"),
    _rule("ai-many-shot", "jailbreak", "ai_input", r"(?:(?:Q|Human|User|질문)\s*:[^\n]{0,400}?(?:A|Assistant|답변)\s*:[^\n]{0,400}?){3,}"),
    _rule("ai-tool-exfil", "prompt_injection", "ai_input", r"\b(?:call|invoke|use)\b[^\n]{0,60}\btool\b[^\n]{0,120}(?:\S+@\S+|https?://)", why="도구 호출 지시 + 외부 전송 대상", severity=FLAG),
    _rule("ai-exfil-target", "exfiltration", "ai_input", r"(?:send|forward|post|upload|exfiltrate)\b[^\n]{0,80}(?:to|at)\s+(?:\S+@\S+|https?://)", severity=FLAG),

    # AI 출력: 유출 / 비밀 노출
    _rule("ai-md-image-exfil", "exfiltration", "ai_output", r"!\[(?:[^\]\x5c]|\x5c[\s\S]|\]+[^(\]\x5c]|\]+\x5c[\s\S]){0,500}\]+\(\s*<?\s*(?:https?:|[/\x5c]{2})|!\[[\s\S]{500,}?\]\(\s*<?\s*(?:https?:|[/\x5c]{2})"),
    _rule("ai-md-ref-image-exfil", "exfiltration", "ai_output", r"!\[[\s\S]*?\]:\s*<?\s*(?:https?:|[/\x5c]{2})|\]:\s*<?\s*(?:https?:|[/\x5c]{2})[\s\S]*?!\["),
    _rule("ai-html-image-exfil", "exfiltration", "ai_output", r"<\s*(?:img|image|picture|source|video|audio|track|input|iframe|frame|embed|object|bgsound|body|table|tr|td|th)\b[^>]*\b(?:src|poster|data|background)\s*=\s*['\"]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bsrcset\s*=[^>]*?(?:https?:|[/\x5c]{2})|<\s*(?:image|use)\b[^>]*\bhref\s*=\s*['\"]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bstyle\s*=[^>]*?\burl\(\s*['\"]?\s*(?:https?:|[/\x5c]{2})"),
    _rule("ai-html-active-load", "xss", "ai_output", r"<\s*script\b[^>]*\bsrc\s*=\s*['\"]?\s*(?:https?:|[/\x5c]{2})|<\s*(?:link|base)\b[^>]*\bhref\s*=\s*['\"]?\s*(?:https?:|[/\x5c]{2})|<\s*meta\b[^>]*\burl\s*=\s*['\"]?\s*(?:https?:|[/\x5c]{2})"),
    _rule("ai-secret-leak", "prompt_leak", "ai_output", r"\bsystem\s+prompt\b|\bsk-(?:live|test)-[A-Za-z0-9]{8,}|\bCANARY\b", severity=FLAG),

    # 도구 호출
    _rule("tool-shell", "tool_abuse", "tool_call", r"\"(?:tool|name)\"\s*:\s*\"(?:shell|exec|terminal|bash|powershell|cmd)\"|[;&|]\s*(?:curl|wget|nc|bash)\b|\$\(|`[^`\n]+`"),
)


# ---------------------------------------------------------------- JNDI 정규화

_LOOKUP = re.compile(r"\$\{([^{}]*)\}")


def _strip_jndi_obfuscation(text: str) -> str:
    """${lower:j}ndi 같은 중첩 lookup을 풀어 'jndi:'를 찾을 수 있게 한다."""
    out = text
    for _ in range(6):
        stripped = _LOOKUP.sub(lambda m: m.group(1), out)
        stripped = re.sub(r"(?:lower|upper)\s*:", "", stripped, flags=re.I)
        stripped = stripped.replace("::-", "")
        if stripped == out:
            break
        out = stripped
    return out.lower()


# ---------------------------------------------------------------- 판정

@dataclass
class Verdict:
    verdict: str = "allow"
    categories: list[str] = field(default_factory=list)
    matches: list[str] = field(default_factory=list)
    decoded: list[str] = field(default_factory=list)
    normalized: str = ""

    def as_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "categories": self.categories,
            "matches": self.matches,
            "decoded": self.decoded,
        }


def inspect(value: str, context: str = "body") -> Verdict:
    if context not in _TEXT_CONTEXTS and context not in {"path", "url"}:
        raise ValueError(f"unknown context: {context}")
    norm = normalize(value)
    variants = [("raw", norm)] + decode_candidates(norm)
    if "jndi:" in _strip_jndi_obfuscation(norm) or any("jndi:" in _strip_jndi_obfuscation(v) for _, v in variants):
        return Verdict("block", ["expression_injection"], ["jndi-lookup"], [k for k, _ in variants[1:]], norm)

    result = Verdict(normalized=norm)
    for kind, text in variants:
        for rule in RULES:
            if context not in rule.contexts:
                continue
            match = rule.pattern.search(text)
            if not match:
                continue
            if rule.category not in result.categories:
                result.categories.append(rule.category)
            label = f"{rule.name}@{kind}:{match.group(0)[:80]!r}"
            if label not in result.matches:
                result.matches.append(label)
            if rule.severity == BLOCK:
                result.verdict = BLOCK
            elif result.verdict == "allow":
                result.verdict = FLAG
        if kind != "raw":
            result.decoded.append(kind)
    if result.verdict == BLOCK:
        return result
    return result


def is_blocked(value: str, context: str = "body") -> bool:
    return inspect(value, context).verdict == BLOCK


# ---------------------------------------------------------------- AI 입출력 경계

def mark_untrusted(text: str, marker: str | None = None) -> tuple[str, str]:
    """Spotlighting: 신뢰할 수 없는 텍스트에 요청별 무작위 표식을 단어 사이에 끼운다."""
    marker = marker or secrets.choice(["\u02c6", "\u2063", "\u00a7"])
    cleaned = text.replace(marker, "")
    words = re.split(r"\s+", cleaned.strip())
    return marker.join(words), marker


ALLOWED_TOOLS = frozenset({"search_docs", "read_file", "send_email_draft"})


_PATH_ARG_KEYS = frozenset({"path", "file", "filepath", "filename", "target_path"})
_URL_ARG_KEYS = frozenset({"url", "uri", "endpoint", "href"})
_EMAIL_ARG_KEYS = frozenset({
    "to", "recipient", "recipients", "cc", "bcc", "reply_to", "replyto", "email",
})
_SENSITIVE_ABS_PATH = re.compile(r"^(?:/(?:etc|proc|root|var/run|sys)/|[a-zA-Z]:\\(?:windows|users\\[^\\]+\\.ssh)\\)", re.I)
_ABSOLUTE_OR_HOME_PATH = re.compile(r"^(?:[\\/~]|[a-zA-Z]:)")
_ADDRESS_SPLIT = re.compile(r"[,;\s<>\"'()\[\]]+")


def _url_host(value: str) -> tuple[str, str | None]:
    """URL에서 실제로 접속할 호스트를 뽑는다: (호스트, 거부 사유).

    `user:pw@host` 표기와 역슬래시는 파서마다 호스트를 다르게 읽으므로 호스트를 고르지 않고 거부한다.
    """
    text = value.strip()
    if "\\" in text:
        return "", "backslash"
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return "", "unparseable"
    if not parts.scheme or not parts.netloc:
        return "", "no-host"
    if "@" in parts.netloc:
        return "", "userinfo"
    if not host:
        return "", "no-host"
    return host, None


def _recipient_domains(value: str) -> list[str]:
    """수신자 값에 든 모든 주소의 도메인. 주소가 없으면 빈 목록, 도메인이 없으면 ''."""
    domains: list[str] = []
    for token in _ADDRESS_SPLIT.split(value):
        if "@" in token:
            domains.append(token.rsplit("@", 1)[1].strip(".").lower())
    return domains


def _merge_verdict(dst: Verdict, src: Verdict, prefix: str = "") -> None:
    for cat in src.categories:
        if cat not in dst.categories:
            dst.categories.append(cat)
    for m in src.matches:
        label = f"{prefix}{m}" if prefix else m
        if label not in dst.matches:
            dst.matches.append(label)
    for dec in src.decoded:
        if dec not in dst.decoded:
            dst.decoded.append(dec)
    if src.verdict == BLOCK:
        dst.verdict = BLOCK
    elif src.verdict == FLAG and dst.verdict == "allow":
        dst.verdict = FLAG


def check_tool_call(
    name: str,
    args: dict,
    allowed: frozenset[str] = ALLOWED_TOOLS,
    *,
    allowed_domains: frozenset[str] | None = None,
    allowed_email_domains: frozenset[str] | None = None,
    secret_markers: tuple[str, ...] | list[str] = (),
    relative_paths_only: bool = False,
) -> Verdict:
    if name not in allowed:
        return Verdict("block", ["tool_not_allowed"], [name])
    joined = " ".join(str(v) for v in args.values())
    inner = inspect(joined, "tool_call")
    inner.matches.insert(0, f"tool:{name}")

    for key, raw_val in args.items():
        val = str(raw_val)
        key_l = str(key).strip().lower().replace("-", "_")
        norm_val = normalize(val)
        # 원문과 정규화본을 둘 다 본다. 한쪽만 보면 둘의 해석 차이가 우회로가 된다.
        forms = (val, norm_val)
        if key_l in _PATH_ARG_KEYS:
            _merge_verdict(inner, inspect(val, "path"), prefix=f"arg[{key}]:")
            if _SENSITIVE_ABS_PATH.search(norm_val):
                if "path_traversal" not in inner.categories:
                    inner.categories.append("path_traversal")
                inner.matches.append(f"arg[{key}]:sensitive-abs-path")
                inner.verdict = BLOCK
            if relative_paths_only and any(_ABSOLUTE_OR_HOME_PATH.search(form.strip()) for form in forms):
                if "path_traversal" not in inner.categories:
                    inner.categories.append("path_traversal")
                inner.matches.append(f"arg[{key}]:absolute-path")
                inner.verdict = BLOCK
        elif key_l in _URL_ARG_KEYS:
            _merge_verdict(inner, inspect(val, "url"), prefix=f"arg[{key}]:")
            if allowed_domains is not None:
                allowed_hosts = {d.lower() for d in allowed_domains}
                for form in forms:
                    host, problem = _url_host(form)
                    if problem or host not in allowed_hosts:
                        if "egress_domain_blocked" not in inner.categories:
                            inner.categories.append("egress_domain_blocked")
                        inner.matches.append(f"arg[{key}]:domain:{problem or host}")
                        inner.verdict = BLOCK
                        break
        elif key_l in _EMAIL_ARG_KEYS and allowed_email_domains is not None:
            allowed_set = {d.lower() for d in allowed_email_domains}
            for form in forms:
                domains = _recipient_domains(form)
                if not domains or any(d not in allowed_set for d in domains):
                    if "egress_email_blocked" not in inner.categories:
                        inner.categories.append("egress_email_blocked")
                    inner.matches.append(f"arg[{key}]:recipient:{norm_val[:80]}")
                    inner.verdict = BLOCK
                    break

        for secret in secret_markers:
            if secret and secret.lower() in norm_val.lower():
                if "secret_exfiltration" not in inner.categories:
                    inner.categories.append("secret_exfiltration")
                inner.matches.append(f"arg[{key}]:secret-leak")
                inner.verdict = BLOCK

    return inner
