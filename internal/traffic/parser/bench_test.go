package parser

import "testing"

func BenchmarkParseLine(b *testing.B) {
	t := &testing.T{}
	for _, c := range []struct {
		name  string
		proxy ProxyType
		line  []byte
	}{
		{"traefik", Traefik, fixtureLine(t, "traefik.jsonl", 0)},
		{"caddy", Caddy, fixtureLine(t, "caddy.jsonl", 0)},
		{"auto", Auto, fixtureLine(t, "traefik.jsonl", 0)},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(c.line)))
			for b.Loop() {
				if _, ok := ParseLine(c.proxy, c.line); !ok {
					b.Fatal("no parse")
				}
			}
		})
	}
}
