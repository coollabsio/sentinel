package api

import (
	"errors"
	"math"
	"strconv"
	"time"
)

// The `from`/`to` layout is `YYYY-MM-DDTHH:MM:SSZ` (Go's
// "2006-01-02T15:04:05Z"), parsed and written like the Rust `time` crate
// format `[year]-[month]-[day]T[hour]:[minute]:[second]Z`.

var errTimeFormat = errors.New("invalid date: use YYYY-MM-DDTHH:MM:SSZ")

const (
	minYear = -9999
	maxYear = 9999
)

// parseBound parses a `from`/`to` bound into unix milliseconds UTC. The year
// is four digits with an optional sign; there is no leap second.
func parseBound(s string) (int64, error) {
	p := layoutParser{s: s}
	year := p.year()
	p.literal('-')
	month := p.digits(2)
	p.literal('-')
	day := p.digits(2)
	p.literal('T')
	hour := p.digits(2)
	p.literal(':')
	minute := p.digits(2)
	p.literal(':')
	second := p.digits(2)
	p.literal('Z')
	if p.failed || p.i != len(s) ||
		month < 1 || month > 12 || day < 1 || day > daysIn(year, month) ||
		hour > 23 || minute > 59 || second > 59 {
		return 0, errTimeFormat
	}
	return time.Date(year, time.Month(month), day, hour, minute, second, 0, time.UTC).UnixMilli(), nil
}

type layoutParser struct {
	s      string
	i      int
	failed bool
}

func (p *layoutParser) literal(c byte) {
	if p.failed || p.i >= len(p.s) || p.s[p.i] != c {
		p.failed = true
		return
	}
	p.i++
}

// digits reads exactly n ASCII digits.
func (p *layoutParser) digits(n int) int {
	if p.failed {
		return 0
	}
	v, count := 0, 0
	for count < n && p.i < len(p.s) && '0' <= p.s[p.i] && p.s[p.i] <= '9' {
		v = v*10 + int(p.s[p.i]-'0')
		p.i++
		count++
	}
	if count < n {
		p.failed = true
	}
	return v
}

func (p *layoutParser) year() int {
	if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
		negative := p.s[p.i] == '-'
		p.i++
		y := p.digits(4)
		if negative {
			return -y
		}
		return y
	}
	return p.digits(4)
}

func daysIn(year, month int) int {
	switch month {
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

// formatMillis renders unix milliseconds in the bound layout, for
// `human_friendly_time`, or "" outside the years ±9999.
func formatMillis(ms int64) string {
	t := time.UnixMilli(ms).UTC()
	year := t.Year()
	if year < minYear || year > maxYear {
		return ""
	}
	b := make([]byte, 0, 21)
	if year < 0 {
		b = append(b, '-')
		year = -year
	}
	b = appendPadded(b, year, 4)
	b = append(b, '-')
	b = appendPadded(b, int(t.Month()), 2)
	b = append(b, '-')
	b = appendPadded(b, t.Day(), 2)
	b = append(b, 'T')
	b = appendPadded(b, t.Hour(), 2)
	b = append(b, ':')
	b = appendPadded(b, t.Minute(), 2)
	b = append(b, ':')
	b = appendPadded(b, t.Second(), 2)
	return string(append(b, 'Z'))
}

func appendPadded(b []byte, v, width int) []byte {
	s := strconv.Itoa(v)
	for i := len(s); i < width; i++ {
		b = append(b, '0')
	}
	return append(b, s...)
}

// nowMs is the current time in unix milliseconds.
func nowMs() int64 { return time.Now().UnixMilli() }

// nowBound is the default `to`: the current time at whole-second precision,
// as the Rust code formatted now in the layout and parsed it back.
func nowBound() int64 { return time.Now().Unix() * 1000 }

// fixed2 is Rust's `format!("{:.2}", v)`.
func fixed2(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "inf"
	case math.IsInf(v, -1):
		return "-inf"
	}
	return strconv.FormatFloat(v, 'f', 2, 64)
}
