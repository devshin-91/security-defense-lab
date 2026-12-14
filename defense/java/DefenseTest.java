import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** 공통 코퍼스(TSV)로 Java 구현을 검사한다. */
public final class DefenseTest {

    private static String unescape(String text) {
        StringBuilder sb = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\\' && i + 1 < text.length()) {
                char n = text.charAt(++i);
                switch (n) {
                    case '\\' -> sb.append('\\');
                    case 't' -> sb.append('\t');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    default -> sb.append('\\').append(n);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        Path corpus = Path.of(args.length > 0 ? args[0] : "../../corpus/defense_corpus.tsv");
        List<String> lines = Files.readAllLines(corpus, StandardCharsets.UTF_8);
        int total = 0;
        int failed = 0;
        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank()) continue;
            String[] parts = line.split("\t", 4);
            String id = parts[0];
            String context = parts[1];
            String expect = parts[2];
            String payload = unescape(parts[3]);
            total++;
            String verdict = Defense.inspect(payload, context).verdict();
            if (!verdict.equals(expect)) {
                failed++;
                System.err.printf("FAIL %s: expected %s, got %s (%s)%n", id, expect, verdict,
                        payload.length() > 60 ? payload.substring(0, 60) : payload);
            }
        }
        if (total < 50) throw new IllegalStateException("corpus too small: " + total);
        if (failed > 0) {
            System.err.printf("%d / %d cases failed%n", failed, total);
            System.exit(1);
        }
        System.out.printf("OK - %d cases passed%n", total);
    }

    private DefenseTest() { }
}
