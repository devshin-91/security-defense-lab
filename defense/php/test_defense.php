<?php
/** 공통 코퍼스(JSON)로 PHP 구현을 검사한다. */
declare(strict_types=1);

require __DIR__ . '/defense.php';

$corpusPath = __DIR__ . '/../../corpus/defense_corpus.json';
$corpus = json_decode((string) file_get_contents($corpusPath), true, 512, JSON_THROW_ON_ERROR);
$cases = $corpus['cases'];
if (count($cases) < 50) {
    fwrite(STDERR, "corpus too small\n");
    exit(1);
}

$failed = 0;
foreach ($cases as $case) {
    $verdict = Defense::inspect($case['payload'], $case['context'])['verdict'];
    if ($verdict !== $case['expect']) {
        $failed++;
        fwrite(STDERR, sprintf("FAIL %s: expected %s, got %s (%s)\n", $case['id'], $case['expect'], $verdict, substr($case['payload'], 0, 60)));
    }
}
if ($failed > 0) {
    fwrite(STDERR, sprintf("%d / %d cases failed\n", $failed, count($cases)));
    exit(1);
}
printf("OK - %d cases passed\n", count($cases));
