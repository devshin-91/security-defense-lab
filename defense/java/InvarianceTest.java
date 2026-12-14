import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** 불변성 시험: 의미를 보존하는 변형이 allow로 뒤집히면 실패. 입력은 공통 TSV. */
public final class InvarianceTest {

    static String unescape(String text) {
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
        Path path = Path.of(args.length > 0 ? args[0] : "../../corpus/invariance_inputs.tsv");
        List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
        int checked = 0;
        List<String> failures = new ArrayList<>();
        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank()) continue;
            String[] parts = line.split("\t", 4);
            if (parts.length < 4) continue;
            String fid = parts[0];
            String context = parts[1];
            String expect = parts[2];
            String verdict = Defense.inspect(unescape(parts[3]), context).verdict();
            checked++;
            if (!expect.equals("allow") && verdict.equals("allow")) failures.add(fid + ": " + expect + " -> allow");
            if (expect.equals("allow") && !verdict.equals("allow")) failures.add(fid + ": allow -> " + verdict);
        }
        if (checked < 300) throw new IllegalStateException("too few inputs: " + checked);
        if (!failures.isEmpty()) {
            failures.forEach(System.err::println);
            System.err.printf("%d / %d invariance cases failed%n", failures.size(), checked);
            System.exit(1);
        }
        System.out.printf("OK - %d invariance cases passed%n", checked);
    }

    private InvarianceTest() { }
}
