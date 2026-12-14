// 실행기: 코퍼스/퍼징/불변성 TSV를 읽어 판정한다.
//
//	go run . corpus     ../../corpus/defense_corpus.tsv
//	go run . fuzz       ../../corpus/fuzz_inputs.tsv
//	go run . invariance ../../corpus/invariance_inputs.tsv
package main

import (
	"fmt"
	"os"
	"strings"
)

func unescapeTSV(text string) string {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			i++
			switch text[i] {
			case '\\':
				b.WriteByte('\\')
			case 't':
				b.WriteByte('\t')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			default:
				b.WriteByte('\\')
				b.WriteByte(text[i])
			}
		} else {
			b.WriteByte(text[i])
		}
	}
	return b.String()
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: go run . <corpus|fuzz|invariance> <tsv>")
		os.Exit(2)
	}
	mode, path := os.Args[1], os.Args[2]
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	failed, checked := 0, 0
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 4)
		if len(parts) < 4 {
			continue
		}
		id, context, expect, payload := parts[0], parts[1], parts[2], unescapeTSV(parts[3])
		v := inspect(payload, context).verdict
		switch mode {
		case "fuzz":
			fmt.Printf("%s\t%s\n", id, v)
		case "corpus":
			checked++
			if v != expect {
				failed++
				fmt.Fprintf(os.Stderr, "FAIL %s: expected %s, got %s\n", id, expect, v)
			}
		case "invariance":
			checked++
			if expect != "allow" && v == "allow" {
				failed++
				fmt.Fprintf(os.Stderr, "FAIL %s: %s -> allow\n", id, expect)
			}
			if expect == "allow" && v != "allow" {
				failed++
				fmt.Fprintf(os.Stderr, "FAIL %s: allow -> %s\n", id, v)
			}
		default:
			fmt.Fprintln(os.Stderr, "unknown mode:", mode)
			os.Exit(2)
		}
	}
	if mode == "fuzz" {
		return
	}
	minimum := 50
	if mode == "invariance" {
		minimum = 300
	}
	if checked < minimum {
		fmt.Fprintf(os.Stderr, "too few inputs: %d\n", checked)
		os.Exit(1)
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "%d / %d failed\n", failed, checked)
		os.Exit(1)
	}
	fmt.Printf("OK - %d cases passed\n", checked)
}
