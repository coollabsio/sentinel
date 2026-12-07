package woothee

import "testing"

type fieldWant struct{ field, want string }

type crateCase struct {
	file, ua string
	wants    []fieldWant
}

func TestRustCrateCases(t *testing.T) {
	for _, c := range crateCases {
		got, ok := Parse(c.ua)
		if !ok {
			t.Errorf("%s: %q: Parse returned ok=false", c.file, c.ua)
			continue
		}
		fields := map[string]string{
			"name":         got.Name,
			"category":     got.Category,
			"os":           got.OS,
			"os_version":   got.OSVersion,
			"browser_type": got.BrowserType,
			"version":      got.Version,
			"vendor":       got.Vendor,
		}
		for _, w := range c.wants {
			if g, known := fields[w.field]; !known || g != w.want {
				t.Errorf("%s: %q: %s = %q, want %q", c.file, c.ua, w.field, g, w.want)
			}
		}
	}
}
