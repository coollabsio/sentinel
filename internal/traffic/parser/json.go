package parser

import (
	"math"
	"strconv"
	"unicode/utf8"
)

// decoder is a JSON scanner with the acceptance rules of serde_json 1.x reading
// from a byte slice (no float_roundtrip, no arbitrary_precision): RFC 8259
// grammar, strings must decode to valid UTF-8 with paired surrogate escapes,
// numbers convert with serde_json's own algorithm, skipped values are checked
// for syntax only.
type decoder struct {
	b       []byte
	i       int
	scratch []byte
	stack   []byte
}

func (d *decoder) peek() byte {
	if d.i < len(d.b) {
		return d.b[d.i]
	}
	return 0
}

// skipWS skips JSON whitespace and returns the next byte, or 0 at the end.
func (d *decoder) skipWS() byte {
	for d.i < len(d.b) {
		switch c := d.b[d.i]; c {
		case ' ', '\n', '\t', '\r':
			d.i++
		default:
			return c
		}
	}
	return 0
}

// end reports whether only whitespace remains.
func (d *decoder) end() bool {
	d.skipWS()
	return d.i == len(d.b)
}

func (d *decoder) literal(rest string) bool {
	if len(d.b)-d.i < len(rest) || string(d.b[d.i:d.i+len(rest)]) != rest {
		return false
	}
	d.i += len(rest)
	return true
}

func (d *decoder) colon() bool {
	if d.skipWS() != ':' {
		return false
	}
	d.i++
	return true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (d *decoder) skipDigits() {
	for isDigit(d.peek()) {
		d.i++
	}
}

// stringBody decodes a string whose opening quote was consumed. The result aliases
// the input or the scratch buffer and is valid until the next call.
func (d *decoder) stringBody() ([]byte, bool) {
	start := d.i
	escaped := false
	d.scratch = d.scratch[:0]
	for {
		for d.i < len(d.b) {
			if c := d.b[d.i]; c == '"' || c == '\\' || c < 0x20 {
				break
			}
			d.i++
		}
		if d.i == len(d.b) {
			return nil, false
		}
		switch d.b[d.i] {
		case '"':
			out := d.b[start:d.i]
			if escaped {
				d.scratch = append(d.scratch, out...)
				out = d.scratch
			}
			d.i++
			return out, utf8.Valid(out)
		case '\\':
			escaped = true
			d.scratch = append(d.scratch, d.b[start:d.i]...)
			d.i++
			if !d.escape() {
				return nil, false
			}
			start = d.i
		default:
			return nil, false
		}
	}
}

func (d *decoder) escape() bool {
	if d.i == len(d.b) {
		return false
	}
	c := d.b[d.i]
	d.i++
	switch c {
	case '"', '\\', '/':
		d.scratch = append(d.scratch, c)
	case 'b':
		d.scratch = append(d.scratch, '\b')
	case 'f':
		d.scratch = append(d.scratch, '\f')
	case 'n':
		d.scratch = append(d.scratch, '\n')
	case 'r':
		d.scratch = append(d.scratch, '\r')
	case 't':
		d.scratch = append(d.scratch, '\t')
	case 'u':
		n, ok := d.hex4()
		if !ok || n >= 0xDC00 && n <= 0xDFFF {
			return false
		}
		if n >= 0xD800 && n <= 0xDBFF {
			if !d.literal(`\u`) {
				return false
			}
			n2, ok := d.hex4()
			if !ok || n2 < 0xDC00 || n2 > 0xDFFF {
				return false
			}
			n = (n-0xD800)<<10 | (n2 - 0xDC00) + 0x10000
		}
		d.scratch = utf8.AppendRune(d.scratch, rune(n))
	default:
		return false
	}
	return true
}

func (d *decoder) hex4() (uint32, bool) {
	if len(d.b)-d.i < 4 {
		return 0, false
	}
	var n uint32
	for _, c := range d.b[d.i : d.i+4] {
		switch {
		case isDigit(c):
			n = n<<4 | uint32(c-'0')
		case c >= 'a' && c <= 'f':
			n = n<<4 | uint32(c-'a'+10)
		case c >= 'A' && c <= 'F':
			n = n<<4 | uint32(c-'A'+10)
		default:
			return 0, false
		}
	}
	d.i += 4
	return n, true
}

// skipStr skips a string whose opening quote was consumed, checking escape
// syntax and control characters but not UTF-8 or surrogate pairing.
func (d *decoder) skipStr() bool {
	for d.i < len(d.b) {
		c := d.b[d.i]
		d.i++
		switch {
		case c == '"':
			return true
		case c == '\\':
			if d.i == len(d.b) {
				return false
			}
			e := d.b[d.i]
			d.i++
			switch e {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				if _, ok := d.hex4(); !ok {
					return false
				}
			default:
				return false
			}
		case c < 0x20:
			return false
		}
	}
	return false
}

// skipNumber checks number syntax without converting it.
func (d *decoder) skipNumber() bool {
	if d.peek() == '-' {
		d.i++
	}
	switch c := d.peek(); {
	case c == '0':
		d.i++
		if isDigit(d.peek()) {
			return false
		}
	case c >= '1' && c <= '9':
		d.skipDigits()
	default:
		return false
	}
	if d.peek() == '.' {
		d.i++
		if !isDigit(d.peek()) {
			return false
		}
		d.skipDigits()
	}
	if c := d.peek(); c == 'e' || c == 'E' {
		d.i++
		if c := d.peek(); c == '+' || c == '-' {
			d.i++
		}
		if !isDigit(d.peek()) {
			return false
		}
		d.skipDigits()
	}
	return true
}

// skip consumes any value, as serde's IgnoredAny does: syntax only, no
// nesting limit.
func (d *decoder) skip() bool {
	stack := d.stack[:0]
	defer func() { d.stack = stack[:0] }()
	for {
		switch c := d.skipWS(); c {
		case 'n':
			d.i++
			if !d.literal("ull") {
				return false
			}
		case 't':
			d.i++
			if !d.literal("rue") {
				return false
			}
		case 'f':
			d.i++
			if !d.literal("alse") {
				return false
			}
		case '"':
			d.i++
			if !d.skipStr() {
				return false
			}
		case '[', '{':
			d.i++
			if d.skipWS() == closing(c) {
				d.i++
				break
			}
			stack = append(stack, c)
			if c == '{' && !d.skipKey() {
				return false
			}
			continue
		default:
			if c != '-' && !isDigit(c) || !d.skipNumber() {
				return false
			}
		}
		for {
			if len(stack) == 0 {
				return true
			}
			top := stack[len(stack)-1]
			c := d.skipWS()
			if c == closing(top) {
				d.i++
				stack = stack[:len(stack)-1]
				continue
			}
			if c != ',' {
				return false
			}
			d.i++
			if top == '{' && !d.skipKey() {
				return false
			}
			break
		}
	}
}

func closing(open byte) byte {
	if open == '[' {
		return ']'
	}
	return '}'
}

func (d *decoder) skipKey() bool {
	if d.skipWS() != '"' {
		return false
	}
	d.i++
	return d.skipStr() && d.colon()
}

type numKind uint8

const (
	numU64 numKind = iota
	numI64
	numF64
)

type number struct {
	kind numKind
	u    uint64
	i    int64
	f    float64
}

var pow10 = func() (t [309]float64) {
	for i := range t {
		t[i], _ = strconv.ParseFloat("1e"+strconv.Itoa(i), 64)
	}
	return t
}()

func (d *decoder) number() (number, bool) {
	switch c := d.skipWS(); {
	case c == '-':
		d.i++
		return d.integer(false)
	case isDigit(c):
		return d.integer(true)
	}
	return number{}, false
}

func overflowU64(a, digit uint64) bool {
	const m = math.MaxUint64
	return a >= m/10 && (a > m/10 || digit > m%10)
}

func (d *decoder) integer(positive bool) (number, bool) {
	c := d.peek()
	d.i++
	switch {
	case c == '0':
		if isDigit(d.peek()) {
			return number{}, false
		}
		return d.afterInteger(positive, 0)
	case c >= '1' && c <= '9':
		sig := uint64(c - '0')
		for {
			c := d.peek()
			if !isDigit(c) {
				return d.afterInteger(positive, sig)
			}
			digit := uint64(c - '0')
			if overflowU64(sig, digit) {
				f, ok := d.longInteger(positive, sig)
				return number{kind: numF64, f: f}, ok
			}
			d.i++
			sig = sig*10 + digit
		}
	}
	return number{}, false
}

func (d *decoder) afterInteger(positive bool, sig uint64) (number, bool) {
	switch d.peek() {
	case '.':
		f, ok := d.decimal(positive, sig, 0)
		return number{kind: numF64, f: f}, ok
	case 'e', 'E':
		f, ok := d.exponent(positive, sig, 0)
		return number{kind: numF64, f: f}, ok
	}
	if positive {
		return number{kind: numU64, u: sig}, true
	}
	if neg := -int64(sig); neg < 0 {
		return number{kind: numI64, i: neg}, true
	}
	return number{kind: numF64, f: -float64(sig)}, true
}

func (d *decoder) decimal(positive bool, sig uint64, expBefore int32) (float64, bool) {
	d.i++
	var expAfter int32
	for {
		c := d.peek()
		if !isDigit(c) {
			break
		}
		digit := uint64(c - '0')
		if overflowU64(sig, digit) {
			return d.decimalOverflow(positive, sig, expBefore+expAfter)
		}
		d.i++
		sig = sig*10 + digit
		expAfter--
	}
	if expAfter == 0 {
		return 0, false
	}
	exp := expBefore + expAfter
	if c := d.peek(); c == 'e' || c == 'E' {
		return d.exponent(positive, sig, exp)
	}
	return f64FromParts(positive, sig, exp)
}

func (d *decoder) exponent(positive bool, sig uint64, startExp int32) (float64, bool) {
	d.i++
	positiveExp := true
	switch d.peek() {
	case '+':
		d.i++
	case '-':
		d.i++
		positiveExp = false
	}
	c := d.peek()
	if !isDigit(c) {
		return 0, false
	}
	d.i++
	exp := int32(c - '0')
	for {
		c := d.peek()
		if !isDigit(c) {
			break
		}
		d.i++
		digit := int32(c - '0')
		if exp >= math.MaxInt32/10 && (exp > math.MaxInt32/10 || digit > math.MaxInt32%10) {
			if sig != 0 && positiveExp {
				return 0, false
			}
			d.skipDigits()
			if positive {
				return 0, true
			}
			return math.Copysign(0, -1), true
		}
		exp = exp*10 + digit
	}
	final := int64(startExp) - int64(exp)
	if positiveExp {
		final = int64(startExp) + int64(exp)
	}
	return f64FromParts(positive, sig, int32(max(math.MinInt32, min(math.MaxInt32, final))))
}

func (d *decoder) longInteger(positive bool, sig uint64) (float64, bool) {
	var exp int32
	for {
		switch c := d.peek(); {
		case isDigit(c):
			d.i++
			exp++
		case c == '.':
			return d.decimal(positive, sig, exp)
		case c == 'e' || c == 'E':
			return d.exponent(positive, sig, exp)
		default:
			return f64FromParts(positive, sig, exp)
		}
	}
}

func (d *decoder) decimalOverflow(positive bool, sig uint64, exp int32) (float64, bool) {
	d.skipDigits()
	if c := d.peek(); c == 'e' || c == 'E' {
		return d.exponent(positive, sig, exp)
	}
	return f64FromParts(positive, sig, exp)
}

func f64FromParts(positive bool, sig uint64, exp int32) (float64, bool) {
	f := float64(sig)
	for {
		abs := int64(exp)
		if abs < 0 {
			abs = -abs
		}
		if abs < int64(len(pow10)) {
			if exp >= 0 {
				f *= pow10[abs]
				if math.IsInf(f, 0) {
					return 0, false
				}
			} else {
				f /= pow10[abs]
			}
			break
		}
		if f == 0 {
			break
		}
		if exp >= 0 {
			return 0, false
		}
		f /= 1e308
		exp += 308
	}
	if !positive {
		f = -f
	}
	return f, true
}

func (d *decoder) u16() (uint16, bool) {
	n, ok := d.number()
	if !ok || n.kind != numU64 || n.u > math.MaxUint16 {
		return 0, false
	}
	return uint16(n.u), true
}

func (d *decoder) u64() (uint64, bool) {
	n, ok := d.number()
	return n.u, ok && n.kind == numU64
}

func (d *decoder) i64() (int64, bool) {
	n, ok := d.number()
	switch {
	case !ok:
		return 0, false
	case n.kind == numI64:
		return n.i, true
	case n.kind == numU64 && n.u <= math.MaxInt64:
		return int64(n.u), true
	}
	return 0, false
}

func (d *decoder) f64() (float64, bool) {
	n, ok := d.number()
	switch n.kind {
	case numU64:
		return float64(n.u), ok
	case numI64:
		return float64(n.i), ok
	}
	return n.f, ok
}

// stringValue decodes a required string value.
func (d *decoder) stringValue() ([]byte, bool) {
	if d.skipWS() != '"' {
		return nil, false
	}
	d.i++
	return d.stringBody()
}

// optString decodes an Option<string>: null yields nil.
func (d *decoder) optString() (*string, bool) {
	if d.skipWS() == 'n' {
		d.i++
		return nil, d.literal("ull")
	}
	b, ok := d.stringValue()
	if !ok {
		return nil, false
	}
	s := string(b)
	return &s, true
}

// fields walks a serde-derived struct, which serde_json accepts either as an
// object (keys matched exactly, unknown keys skipped) or as an array holding
// the fields in declaration order.
type fields struct {
	seq   bool
	first bool
	n     int
	next  int
}

func (d *decoder) beginStruct(n int) (fields, bool) {
	switch d.skipWS() {
	case '{':
		d.i++
		return fields{first: true, n: n}, true
	case '[':
		d.i++
		return fields{seq: true, first: true, n: n}, true
	}
	return fields{}, false
}

// nextField returns the index of the next declared field to decode, or -1 once
// the struct is closed.
func (d *decoder) nextField(f *fields, lookup func(key []byte) int) (int, bool) {
	if f.seq {
		return d.nextElement(f)
	}
	for {
		c := d.skipWS()
		if c == '}' {
			d.i++
			return -1, true
		}
		if !f.first {
			if c != ',' {
				return -1, false
			}
			d.i++
			c = d.skipWS()
		}
		f.first = false
		if c != '"' {
			return -1, false
		}
		d.i++
		key, ok := d.stringBody()
		if !ok || !d.colon() {
			return -1, false
		}
		if idx := lookup(key); idx >= 0 {
			return idx, true
		}
		if !d.skip() {
			return -1, false
		}
	}
}

func (d *decoder) nextElement(f *fields) (int, bool) {
	c := d.skipWS()
	if c == ']' {
		d.i++
		f.next = f.n
		return -1, true
	}
	if f.next == f.n {
		return -1, false
	}
	if !f.first {
		if c != ',' {
			return -1, false
		}
		d.i++
		if c := d.skipWS(); c == ']' || c == 0 {
			return -1, false
		}
	}
	f.first = false
	f.next++
	return f.next - 1, true
}

// firstOfSeq decodes an Option<Vec<string>> and returns its first element.
func (d *decoder) firstOfSeq() (*string, bool) {
	c := d.skipWS()
	if c == 'n' {
		d.i++
		return nil, d.literal("ull")
	}
	if c != '[' {
		return nil, false
	}
	d.i++
	var first *string
	for n := 0; ; n++ {
		c := d.skipWS()
		if c == ']' {
			d.i++
			return first, true
		}
		if n > 0 {
			if c != ',' {
				return nil, false
			}
			d.i++
		}
		b, ok := d.stringValue()
		if !ok {
			return nil, false
		}
		if n == 0 {
			s := string(b)
			first = &s
		}
	}
}

const rawValueToken = "$serde_json::private::RawValue"

// shape is what Detect needs to know about a parsed serde_json::Value.
type shape struct {
	object     bool
	traefikKey bool
	uriKey     bool
	caddyReq   bool
}

// document validates a whole input as serde_json::Value does, with the
// raw_value feature that axum enables in the shipped binary.
func (d *decoder) document() (shape, bool) {
	s, ok := d.value(128)
	return s, ok && d.end()
}

func (d *decoder) value(depth int) (shape, bool) {
	switch c := d.skipWS(); c {
	case 'n':
		d.i++
		return shape{}, d.literal("ull")
	case 't':
		d.i++
		return shape{}, d.literal("rue")
	case 'f':
		d.i++
		return shape{}, d.literal("alse")
	case '"':
		d.i++
		_, ok := d.stringBody()
		return shape{}, ok
	case '[':
		if depth--; depth == 0 {
			return shape{}, false
		}
		d.i++
		for n := 0; ; n++ {
			c := d.skipWS()
			if c == ']' {
				d.i++
				return shape{}, true
			}
			if n > 0 {
				if c != ',' {
					return shape{}, false
				}
				d.i++
				if c := d.skipWS(); c == ']' || c == 0 {
					return shape{}, false
				}
			}
			if _, ok := d.value(depth); !ok {
				return shape{}, false
			}
		}
	case '{':
		if depth--; depth == 0 {
			return shape{}, false
		}
		d.i++
		return d.object(depth)
	default:
		_, ok := d.number()
		return shape{}, ok
	}
}

func (d *decoder) object(depth int) (shape, bool) {
	s := shape{object: true}
	for n := 0; ; n++ {
		c := d.skipWS()
		if c == '}' {
			d.i++
			return s, true
		}
		if n > 0 {
			if c != ',' {
				return s, false
			}
			d.i++
			c = d.skipWS()
		}
		if c != '"' {
			return s, false
		}
		d.i++
		key, ok := d.stringBody()
		if !ok || !d.colon() {
			return s, false
		}
		if n == 0 && string(key) == rawValueToken {
			return d.rawValue()
		}
		const (
			other = iota
			traefik
			uri
			request
		)
		kind := other
		switch string(key) {
		case "RouterName", "RequestMethod":
			kind = traefik
		case "uri":
			kind = uri
		case "request":
			kind = request
		}
		child, ok := d.value(depth)
		if !ok {
			return s, false
		}
		switch kind {
		case traefik:
			s.traefikKey = true
		case uri:
			s.uriKey = true
		case request:
			s.caddyReq = child.object && child.uriKey
		}
	}
}

// rawValue handles an object whose first key is serde_json's RawValue token:
// the value must be a string holding a JSON document, which replaces the
// object, and the object must end right after it.
func (d *decoder) rawValue() (shape, bool) {
	src, ok := d.stringValue()
	if !ok {
		return shape{}, false
	}
	inner := decoder{b: src}
	s, ok := inner.document()
	if !ok || d.skipWS() != '}' {
		return shape{}, false
	}
	d.i++
	return s, true
}
