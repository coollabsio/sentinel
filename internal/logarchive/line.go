package logarchive

import (
	"bytes"
	"cmp"
	"fmt"
	"time"
)

// Timestamp is a log timestamp as (seconds, nanoseconds) since the epoch.
// Compared numerically: Docker trims trailing zeros from the fraction, so the
// text of two timestamps does not order the way the instants do.
type Timestamp struct {
	secs  int64
	nanos uint32
}

func timestampFromUnixNanos(nanos int64) Timestamp {
	secs, rem := nanos/1e9, nanos%1e9
	if rem < 0 {
		secs, rem = secs-1, rem+1e9
	}
	return Timestamp{secs: secs, nanos: uint32(rem)}
}

func now() Timestamp {
	t := time.Now()
	return Timestamp{secs: t.Unix(), nanos: uint32(t.Nanosecond())}
}

func (t Timestamp) Compare(u Timestamp) int {
	if c := cmp.Compare(t.secs, u.secs); c != 0 {
		return c
	}
	return cmp.Compare(t.nanos, u.nanos)
}

// String is RFC 3339 in UTC with exactly nine fraction digits, as `docker
// logs --timestamps` prints it: `2026-10-27T10:15:30.123456789Z`.
func (t Timestamp) String() string {
	at := time.Unix(t.secs, 0).UTC()
	return fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02d.%09dZ",
		at.Year(), int(at.Month()), at.Day(), at.Hour(), at.Minute(), at.Second(), t.nanos)
}

// parseTimestamp accepts any RFC 3339 timestamp, with any fraction length and
// any offset. It follows the Rust `time` crate's Rfc3339 parser: any one byte
// separates date and time, `z` matches like `Z`, fraction digits past the
// ninth are dropped, and second 60 is accepted only as the last second of a
// UTC month, read as 23:59:59.999999999.
func parseTimestamp(text string) (Timestamp, bool) {
	p := tsParser{s: text, ok: true}
	year := p.digits(4)
	p.lit('-')
	month := p.digits(2)
	p.lit('-')
	day := p.digits(2)
	p.skip()
	hour := p.digits(2)
	p.lit(':')
	minute := p.digits(2)
	p.lit(':')
	second := p.digits(2)
	nanos := 0
	if p.ok && p.peek('.') {
		p.pos++
		if !p.isDigit() {
			return Timestamp{}, false
		}
		for mult := 100_000_000; p.isDigit(); mult /= 10 {
			nanos += int(p.s[p.pos]-'0') * mult
			p.pos++
		}
	}
	offset := 0
	switch {
	case !p.ok:
	case p.peek('Z') || p.peek('z'):
		p.pos++
	case p.peek('+') || p.peek('-'):
		sign := 1
		if p.s[p.pos] == '-' {
			sign = -1
		}
		p.pos++
		oh := p.digits(2)
		p.lit(':')
		om := p.digits(2)
		if oh > 23 || om > 59 {
			return Timestamp{}, false
		}
		offset = sign * (oh*3600 + om*60)
	default:
		p.ok = false
	}
	if !p.ok || p.pos != len(p.s) {
		return Timestamp{}, false
	}
	leap := second == 60
	if leap {
		second, nanos = 59, 999_999_999
	}
	if month < 1 || month > 12 || day < 1 || day > daysIn(year, time.Month(month)) ||
		hour > 23 || minute > 59 || second > 59 {
		return Timestamp{}, false
	}
	local := time.Date(year, time.Month(month), day, hour, minute, second, 0, time.UTC)
	ts := Timestamp{secs: local.Unix() - int64(offset), nanos: uint32(nanos)}
	if leap {
		utc := time.Unix(ts.secs, 0).UTC()
		if utc.Hour() != 23 || utc.Minute() != 59 || utc.Second() != 59 ||
			utc.Day() != daysIn(utc.Year(), utc.Month()) {
			return Timestamp{}, false
		}
	}
	return ts, true
}

func daysIn(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

type tsParser struct {
	s   string
	pos int
	ok  bool
}

func (p *tsParser) isDigit() bool {
	return p.pos < len(p.s) && p.s[p.pos] >= '0' && p.s[p.pos] <= '9'
}

func (p *tsParser) peek(c byte) bool { return p.pos < len(p.s) && p.s[p.pos] == c }

func (p *tsParser) digits(n int) int {
	v := 0
	for range n {
		if !p.ok || !p.isDigit() {
			p.ok = false
			return 0
		}
		v = v*10 + int(p.s[p.pos]-'0')
		p.pos++
	}
	return v
}

func (p *tsParser) lit(c byte) {
	if p.ok && p.peek(c) {
		p.pos++
		return
	}
	p.ok = false
}

func (p *tsParser) skip() {
	if p.ok && p.pos < len(p.s) {
		p.pos++
		return
	}
	p.ok = false
}

// record is one log line: its timestamp and its text without the trailing
// newline.
type record struct {
	at   Timestamp
	text []byte
}

// line is `<timestamp> <text>\n`.
func (r record) line() []byte {
	ts := r.at.String()
	out := make([]byte, 0, len(ts)+len(r.text)+2)
	out = append(out, ts...)
	out = append(out, ' ')
	out = append(out, r.text...)
	return append(out, '\n')
}

// parseChunk splits a chunk of a `timestamps=true` log stream into records.
// A Docker frame is normally one `<timestamp> <text>` line; a piece without
// a timestamp (a TTY continuation) takes the timestamp before it, or fallback
// when the chunk starts without one.
func parseChunk(chunk []byte, fallback Timestamp) []record {
	chunk = bytes.TrimSuffix(chunk, []byte("\n"))
	at := fallback
	pieces := bytes.Split(chunk, []byte("\n"))
	records := make([]record, 0, len(pieces))
	for _, piece := range pieces {
		if r, ok := splitTimestamp(piece); ok {
			at = r.at
			records = append(records, r)
		} else {
			records = append(records, record{at: at, text: piece})
		}
	}
	return records
}

func splitTimestamp(line []byte) (record, bool) {
	token, text, found := bytes.Cut(line, []byte(" "))
	if !found {
		return record{}, false
	}
	at, ok := parseTimestamp(string(token))
	if !ok {
		return record{}, false
	}
	return record{at: at, text: text}, true
}

// exitMarker is the line appended when a container exits. at must be on
// Docker's clock and not before the last archived line, so it can be the
// resume point.
func exitMarker(at Timestamp, exitCode int64, oomKilled bool) []byte {
	oom := ""
	if oomKilled {
		oom = ", OOM killed"
	}
	return fmt.Appendf(nil, "%s [coolify] Container exited with code %d%s\n", at, exitCode, oom)
}

// resumePoint is the timestamp of the last line of an archive tail. Exit
// markers carry Docker's clock too, so they count like log lines.
func resumePoint(tail []byte) (Timestamp, bool) {
	for {
		i := bytes.LastIndexByte(tail, '\n')
		if r, ok := splitTimestamp(tail[i+1:]); ok {
			return r.at, true
		}
		if i < 0 {
			return Timestamp{}, false
		}
		tail = tail[:i]
	}
}
