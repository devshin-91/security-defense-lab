<?php
/** 차등 퍼징용 실행기: TSV 입력을 읽어 id<TAB>verdict 를 출력한다. */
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

$path = $argv[1] ?? __DIR__ . '/../../corpus/fuzz_inputs.tsv';
$lines = file($path, FILE_IGNORE_NEW_LINES);
foreach (array_slice($lines, 1) as $line) {
    if ($line === '') {
        continue;
    }
    $parts = explode("\t", $line, 4);
    if (count($parts) < 4) {
        continue;
    }
    [$fid, $context, , $payload] = $parts;
    echo $fid . "\t" . Defense::inspect(unescape_tsv($payload), $context)['verdict'] . "\n";
}
