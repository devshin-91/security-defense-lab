<?php
/** 불변성 시험: 의미를 보존하는 변형이 allow로 뒤집히면 실패. 입력은 공통 TSV. */
declare(strict_types=1);

require __DIR__ . '/defense.php';

function unescape_tsv(string $text): string
{
    $out = '';
    $i = 0;
    $len = strlen($text);
    while ($i < $len) {
        if ($text[$i] === '\\' && $i + 1 < $len) {
            $n = $text[$i + 1];
            $out .= match ($n) {
                '\\' => '\\',
                't' => "\t",
                'n' => "\n",
                'r' => "\r",
                default => '\\' . $n,
            };
            $i += 2;
        } else {
            $out .= $text[$i];
            $i++;
        }
    }
    return $out;
}

$path = $argv[1] ?? __DIR__ . '/../../corpus/invariance_inputs.tsv';
$lines = file($path, FILE_IGNORE_NEW_LINES) ?: [];
$checked = 0;
$failures = [];
foreach (array_slice($lines, 1) as $line) {
    if ($line === '') {
        continue;
    }
    $parts = explode("\t", $line, 4);
    if (count($parts) < 4) {
        continue;
    }
    [$fid, $context, $expect, $payload] = $parts;
    $verdict = Defense::inspect(unescape_tsv($payload), $context)['verdict'];
    $checked++;
    if ($expect !== 'allow' && $verdict === 'allow') {
        $failures[] = "$fid: $expect -> allow";
    }
    if ($expect === 'allow' && $verdict !== 'allow') {
        $failures[] = "$fid: allow -> $verdict";
    }
}
if ($checked < 300) {
    fwrite(STDERR, "too few inputs: $checked\n");
    exit(1);
}
if ($failures !== []) {
    fwrite(STDERR, implode("\n", $failures) . "\n");
    fwrite(STDERR, count($failures) . " / $checked invariance cases failed\n");
    exit(1);
}
echo "OK - $checked invariance cases passed\n";
