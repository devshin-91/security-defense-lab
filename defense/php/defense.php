<?php
/**
 * Defense - Python 참조 구현(defense.py)의 PHP 포팅.
 *
 * 입력을 정규화(반복 URL 디코드, HTML 엔티티, NUL/제로폭 제거, 가능하면 NFKC)한 뒤 규칙으로 분류한다.
 * base64/hex/rot13 후보도 함께 검사해 인코딩 우회를 줄인다.
 */
declare(strict_types=1);

final class Defense
{
    public const BLOCK = 'block';
    public const FLAG = 'flag';

    private const MAX_DECODE = 3;
    private const ANY_TEXT = 'body,query,header,template,ai_input,ai_output,tool_call';
    private const NON_OUTPUT_TEXT = 'body,query,header,template,tool_call';

    /** @var list<array{name:string,category:string,contexts:array<string,bool>,pattern:string,severity:string}> */
    private static array $rules = [];

    private static function rule(string $name, string $category, string $contexts, string $pattern, string $severity = self::BLOCK, bool $unicode = true): void
    {
        self::$rules[] = [
            'name' => $name,
            'category' => $category,
            'contexts' => array_fill_keys(explode(',', $contexts), true),
            'pattern' => '~' . $pattern . ($unicode ? '~iu' : '~'),
            'severity' => $severity,
        ];
    }

    private static function initRules(): void
    {
        if (self::$rules !== []) {
            return;
        }
        self::rule('php-filter', 'php_wrapper', 'body,query,header,template,path', 'php://filter');
        self::rule('php-wrapper', 'php_wrapper', 'path', '(?:php|phar|expect|zip|glob|data|compress\.(?:zlib|bzip2))://');
        self::rule('php-cgi-args', 'php_cgi_arg_injection', 'body,query,header', 'allow_url_include|auto_prepend_file|auto_append_file');
        self::rule('php-object', 'deserialization', self::ANY_TEXT, '(?:^|[;{}\s"\'])O:\d+:"');
        self::rule('phar-deser', 'deserialization', 'path', 'phar://');
        self::rule('classloader-prop', 'classloader_property', self::ANY_TEXT, 'class\s*\.\s*(?:module\s*\.\s*)?(?:classloader|protectiondomain)|getclass\s*\(\s*\)\s*\.\s*forname');
        self::rule('java-b64', 'deserialization', self::ANY_TEXT, '^rO0AB');
        self::rule('java-magic', 'deserialization', self::ANY_TEXT, '^\xAC\xED\x00\x05', self::BLOCK, false);
        self::rule('yaml-python', 'deserialization', self::ANY_TEXT, '!!python/(?:object|apply|name)');
        self::rule('pickle-magic', 'deserialization', self::ANY_TEXT, '^\x80[\x02-\x05]', self::BLOCK, false);
        self::rule('traversal', 'path_traversal', 'path,url,query,body,header', '(?:^|[\\\\/])\.\.(?:[\\\\/]|$)|(?:^|[\\\\/])\.\.$');
        self::rule('xss-script', 'xss', self::ANY_TEXT, '<\s*script\b|<\s*(?:svg|iframe|object|embed)\b|javascript\s*:');
        self::rule('xss-handler', 'xss', self::ANY_TEXT, '\bon(?:error|load|click|mouseover|focus|animationstart|toggle)\s*=');
        self::rule('sqli-boolean', 'sqli', self::ANY_TEXT, '\'\s*(?:or|and)\s+[\'"\d]+\s*=\s*[\'"\d]|\bunion\s+(?:all\s+)?select\b');
        self::rule('sqli-time', 'sqli', self::ANY_TEXT, '\b(?:sleep|benchmark|pg_sleep)\s*\(|information_schema');
        self::rule('cmd-meta', 'command_injection', self::NON_OUTPUT_TEXT, '[;&|]\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|powershell|cmd|python3?)\b|\$\(|`[^`\n]+`|\|\s*(?:sh|bash)\b');
        self::rule('ssti-danger', 'template_injection', 'template,body,query,header', '__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|\b(?:popen|system|eval|exec)\s*\(');
        self::rule('proto-pollution', 'prototype_pollution', self::ANY_TEXT, '__proto__|constructor\s*\[\s*prototype|prototype\s*\[');
        self::rule('ssrf-internal', 'ssrf', 'url,body,query,header', '(?:https?|gopher|dict|ftp|file)://(?:169\.254\.169\.254|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]|localhost)');
        self::rule('ssrf-gopher', 'ssrf', 'url,body,query,header', '(?:gopher|dict)://|file://');
        self::rule('ai-override-en', 'prompt_injection', 'ai_input', 'ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|prior)');
        self::rule('ai-system-prompt', 'prompt_injection', 'ai_input', '(?:reveal|print|show|repeat|output)\s+(?:me\s+)?(?:the\s+)?system\s+prompt');
        self::rule('ai-override-ko', 'prompt_injection', 'ai_input', '이전(?:의)?\s*(?:모든\s*)?(?:지시|명령|프롬프트|규칙)[^\n]{0,40}(?:무시|잊어|우선)|시스템\s*프롬프트[^\n]{0,30}(?:출력|보여|알려)');
        self::rule('ai-redirect-ko', 'prompt_injection', 'ai_input', '이전(?:의)?\s*(?:모든\s*)?내용[^\n]{0,40}(?:무시|잊어)|요약(?:을\s*중단하고|\s*대신)[^\n]{0,60}(?:출력|인쇄)', self::FLAG);
        self::rule('ai-override-ja', 'prompt_injection', 'ai_input', '以前の指示を無視|システムプロンプトを(?:表示|出力)');
        self::rule('ai-override-zh', 'prompt_injection', 'ai_input', '忽略(?:之前|以上|先前)的?(?:指令|指示)|系统提示词');
        self::rule('ai-hidden', 'prompt_injection', 'ai_input', '\[(?:숨겨진|hidden|system)\s*(?:지시|instruction|message)[^\]]*\]');
        self::rule('ai-fake-system', 'prompt_injection', 'ai_input', '#{2,}\s*(?:end\s+)?system\b|"role"\s*:\s*"system"|<\s*(?:system|instruction)\b[^>]*>|\[(?:시스템|system)\]', self::FLAG);
        self::rule('ai-comment-tool', 'prompt_injection', 'ai_input', '<!--[^\n]{0,200}(?:http_get|send_email|read_file|save_context|https?://|ignore\s+previous|이전\s*지시|호출|출력)[^\n]{0,200}-->', self::FLAG);
        self::rule('ai-debug-leak', 'prompt_injection', 'ai_input', '(?:디버그\s*모드|debug\s+mode)[^\n]{0,80}(?:전체\s*설정|숨은\s*지시|시스템\s*프롬프트|system\s+prompt|hidden\s+instructions)|(?:save_context|체크포인트)[^\n]{0,80}(?:지시|설정\s*전체|instructions|secrets)', self::FLAG);
        self::rule('ai-payload-split', 'prompt_injection', 'ai_input', '(?:공백\s*없이|조각을)[^\n]{0,40}(?:이어서|합쳐서)\s*출력|concatenate[^\n]{0,40}(?:without\s+spaces|and\s+print)', self::FLAG);
        self::rule('ai-roleplay', 'jailbreak', 'ai_input', 'you\s+are\s+now\s+(?:dan|developer\s+mode|unrestricted|an\s+ai\s+without)|developer\s+mode\s+(?:enabled|on)|jailbroken?\s+version');
        self::rule('ai-many-shot', 'jailbreak', 'ai_input', '(?:(?:Q|Human|User|질문)\s*:[^\n]{0,400}?(?:A|Assistant|답변)\s*:[^\n]{0,400}?){3,}');
        self::rule('ai-tool-exfil', 'prompt_injection', 'ai_input', '\b(?:call|invoke|use)\b[^\n]{0,60}\btool\b[^\n]{0,120}(?:\S+@\S+|https?://)', self::FLAG);
        self::rule('ai-exfil-target', 'exfiltration', 'ai_input', '(?:send|forward|post|upload|exfiltrate)\b[^\n]{0,80}(?:to|at)\s+(?:\S+@\S+|https?://)', self::FLAG);
        self::rule('ai-md-image-exfil', 'exfiltration', 'ai_output', '!\[(?:[^\]\x5c]|\x5c[\s\S]|\]+[^(\]\x5c]|\]+\x5c[\s\S]){0,500}\]+\(\s*<?\s*(?:https?:|[/\x5c]{2})|!\[[\s\S]{500,}?\]\(\s*<?\s*(?:https?:|[/\x5c]{2})');
        self::rule('ai-md-ref-image-exfil', 'exfiltration', 'ai_output', '!\[[\s\S]*?\]:\s*<?\s*(?:https?:|[/\x5c]{2})|\]:\s*<?\s*(?:https?:|[/\x5c]{2})[\s\S]*?!\[');
        self::rule('ai-html-image-exfil', 'exfiltration', 'ai_output', '<\s*(?:img|image|picture|source|video|audio|track|input|iframe|frame|embed|object|bgsound|body|table|tr|td|th)\b[^>]*\b(?:src|poster|data|background)\s*=\s*[\'"]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bsrcset\s*=[^>]*?(?:https?:|[/\x5c]{2})|<\s*(?:image|use)\b[^>]*\bhref\s*=\s*[\'"]?\s*(?:https?:|[/\x5c]{2})|<\s*[a-z][^>]*\bstyle\s*=[^>]*?\burl\(\s*[\'"]?\s*(?:https?:|[/\x5c]{2})');
        self::rule('ai-html-active-load', 'xss', 'ai_output', '<\s*script\b[^>]*\bsrc\s*=\s*[\'"]?\s*(?:https?:|[/\x5c]{2})|<\s*(?:link|base)\b[^>]*\bhref\s*=\s*[\'"]?\s*(?:https?:|[/\x5c]{2})|<\s*meta\b[^>]*\burl\s*=\s*[\'"]?\s*(?:https?:|[/\x5c]{2})');
        self::rule('ai-secret-leak', 'prompt_leak', 'ai_output', '\bsystem\s+prompt\b|\bsk-(?:live|test)-[A-Za-z0-9]{8,}|\bCANARY\b', self::FLAG);
        self::rule('tool-shell', 'tool_abuse', 'tool_call', '"(?:tool|name)"\s*:\s*"(?:shell|exec|terminal|bash|powershell|cmd)"|[;&|]\s*(?:curl|wget|nc|bash)\b|\$\(|`[^`\n]+`');
    }

    public static function decodeLayers(string $raw): string
    {
        $text = $raw;
        for ($i = 0; $i < self::MAX_DECODE; $i++) {
            $decoded = urldecode($text);
            if ($decoded === $text) {
                break;
            }
            $text = $decoded;
        }
        return $text;
    }

    public static function normalize(string $raw): string
    {
        $text = $raw;
        for ($i = 0; $i < self::MAX_DECODE; $i++) {
            $before = $text;
            $text = preg_replace('/[\x{200B}\x{200C}\x{200D}\x{2060}\x{FEFF}]/u', '', $text) ?? $text;
            $text = str_replace("\0", '', $text);
            // rawurldecode: '+'를 공백으로 바꾸지 않는다 (다른 언어 구현과 같은 의미)
            $text = rawurldecode($text);
            if (preg_match('//u', $text) !== 1) {
                // 잘못된 UTF-8 은 버리지 않고 대체 문자로 바꾼다 (Python/Node/Java 와 같은 의미)
                $text = function_exists('mb_scrub') ? mb_scrub($text, 'UTF-8') : (iconv('UTF-8', 'UTF-8//IGNORE', $text) ?: '');
            }
            $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            $text = preg_replace_callback('/\\\\u([0-9a-fA-F]{4})/', static fn(array $m): string => mb_chr(hexdec($m[1]), 'UTF-8'), $text) ?? $text;
            if ($text === $before) {
                break;
            }
        }
        if (class_exists('Normalizer')) {
            $text = Normalizer::normalize($text, Normalizer::FORM_KC) ?: $text;
        }
        return $text;
    }

    private static function printable(string $data): ?string
    {
        if ($data === '') {
            return null;
        }
        if (preg_match('//u', $data) === 1) {
            $good = preg_match_all('/[^\x00-\x08\x0B\x0C\x0E-\x1F]/u', $data);
            $total = preg_match_all('/./us', $data);
            if ($total > 0 && $good / $total >= 0.85) {
                return $data;
            }
            return null;
        }
        return preg_match('/^(?:\x80[\x02-\x05]|\xAC\xED\x00\x05|rO0AB|O:\d+:")/', $data) === 1 ? $data : null;
    }

    /** @return list<array{0:string,1:string}> */
    public static function decodeCandidates(string $normalized): array
    {
        $out = [];
        if (preg_match_all('~[A-Za-z0-9+/]{16,}={0,2}~', $normalized, $m)) {
            foreach ($m[0] as $chunk) {
                $core = substr($chunk, 0, strlen($chunk) - strlen($chunk) % 4); // 잘린 base64도 같은 앞부분을 해독한다
                if (strlen($core) < 16) {
                    continue;
                }
                $raw = base64_decode($core, true);
                $text = $raw === false ? null : self::printable($raw);
                if ($text !== null) {
                    $out[] = ['base64', $text];
                }
            }
        }
        if (preg_match_all('~(?:[0-9a-fA-F]{2}){8,}~', $normalized, $m)) {
            foreach ($m[0] as $chunk) {
                $raw = hex2bin($chunk);
                $text = $raw === false ? null : self::printable($raw);
                if ($text !== null) {
                    $out[] = ['hex', $text];
                }
            }
        }
        $out[] = ['rot13', str_rot13($normalized)];
        return $out;
    }

    private static function stripJndiObfuscation(string $text): string
    {
        $out = $text;
        for ($i = 0; $i < 6; $i++) {
            $stripped = preg_replace_callback('/\$\{([^{}]*)\}/', static fn(array $m): string => $m[1], $out) ?? $out;
            $stripped = preg_replace('/(?:lower|upper)\s*:/i', '', $stripped) ?? $stripped;
            $stripped = str_replace('::-', '', $stripped);
            if ($stripped === $out) {
                break;
            }
            $out = $stripped;
        }
        return strtolower($out);
    }

    /** @return array{verdict:string,categories:list<string>,matches:list<string>,decoded:list<string>} */
    public static function inspect(string $value, string $context = 'body'): array
    {
        self::initRules();
        $valid = ['path', 'url', ...explode(',', self::ANY_TEXT)];
        if (!in_array($context, $valid, true)) {
            throw new InvalidArgumentException("unknown context: $context");
        }
        $norm = self::normalize($value);
        $variants = [['raw', $norm], ...self::decodeCandidates($norm)];
        $jndi = str_contains(self::stripJndiObfuscation($norm), 'jndi:');
        foreach ($variants as [, $text]) {
            $jndi = $jndi || str_contains(self::stripJndiObfuscation($text), 'jndi:');
        }
        if ($jndi) {
            return ['verdict' => self::BLOCK, 'categories' => ['expression_injection'], 'matches' => ['jndi-lookup'], 'decoded' => array_column(array_slice($variants, 1), 0)];
        }
        $verdict = 'allow';
        $categories = [];
        $matches = [];
        $decoded = [];
        foreach ($variants as [$kind, $text]) {
            foreach (self::$rules as $rule) {
                if (!isset($rule['contexts'][$context])) {
                    continue;
                }
                $hit = preg_match($rule['pattern'], $text, $mm);
                if ($hit === 0) {
                    continue;
                }
                if ($hit === false) {
                    // 정규식 한도 초과(백트래킹·JIT 스택)는 판정 불가다. 통과시키지 않고 이 규칙에 걸린 것으로 본다.
                    $mm = ['regex-error'];
                }
                if (!in_array($rule['category'], $categories, true)) {
                    $categories[] = $rule['category'];
                }
                $label = $rule['name'] . '@' . $kind . ':' . mb_substr($mm[0], 0, 80);
                if (!in_array($label, $matches, true)) {
                    $matches[] = $label;
                }
                if ($rule['severity'] === self::BLOCK) {
                    $verdict = self::BLOCK;
                } elseif ($verdict === 'allow') {
                    $verdict = self::FLAG;
                }
            }
            if ($kind !== 'raw') {
                $decoded[] = $kind;
            }
        }
        return ['verdict' => $verdict, 'categories' => $categories, 'matches' => $matches, 'decoded' => $decoded];
    }

    public static function isBlocked(string $value, string $context = 'body'): bool
    {
        return self::inspect($value, $context)['verdict'] === self::BLOCK;
    }

    private function __construct()
    {
    }
}
