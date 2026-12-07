package parser

// Field orders follow the Rust structs, which also fix the array form.
var (
	caddyFields   = [...]string{"ts", "status", "size", "bytes_read", "duration", "coolify_app_id", "request"}
	requestFields = [...]string{"method", "uri", "host", "proto", "remote_ip", "client_ip", "tls", "headers"}
	headerFields  = [...]string{"User-Agent", "Referer", "Cf-Connecting-Ip", "Cf-Ipcountry", "Cf-Cache-Status"}
	tlsFields     = [...]string{"version"}
)

const (
	caddyRequired   = 1<<0 | 1<<1 | 1<<4 | 1<<6
	requestRequired = 1<<0 | 1<<1 | 1<<2 | 1<<3 | 1<<7
)

func caddyField(key []byte) int   { return fieldIndex(caddyFields[:], key) }
func requestField(key []byte) int { return fieldIndex(requestFields[:], key) }
func headerField(key []byte) int  { return fieldIndex(headerFields[:], key) }
func tlsField(key []byte) int     { return fieldIndex(tlsFields[:], key) }

// ParseCaddy parses one Caddy JSON access-log line. It fails on malformed
// JSON or missing fields. App is the coolify_app_id log field when present and
// non-empty, else the host.
func ParseCaddy(line []byte) (RequestEvent, bool) {
	d := decoder{b: line}
	ev, ok := d.caddy()
	if !ok || !d.end() {
		return RequestEvent{}, false
	}
	return ev, true
}

func (d *decoder) caddy() (RequestEvent, bool) {
	var ev RequestEvent
	f, ok := d.beginStruct(len(caddyFields))
	if !ok {
		return ev, false
	}
	var (
		seen    uint32
		ts, dur float64
		appID   *string
	)
	for {
		idx, ok := d.nextField(&f, caddyField)
		if !ok {
			return ev, false
		}
		if idx < 0 {
			break
		}
		if seen&(1<<idx) != 0 {
			return ev, false
		}
		seen |= 1 << idx
		switch idx {
		case 0:
			ts, ok = d.f64()
		case 1:
			ev.Status, ok = d.u16()
		case 2:
			ev.BytesOut, ok = d.u64()
		case 3:
			ev.BytesIn, ok = d.u64()
		case 4:
			dur, ok = d.f64()
		case 5:
			appID, ok = d.optString()
		case 6:
			ok = d.caddyRequest(&ev)
		}
		if !ok {
			return ev, false
		}
	}
	if seen&caddyRequired != caddyRequired {
		return ev, false
	}
	ev.TsMs = saturatingInt64(ts * 1000.0)
	ev.DurationMs = dur * 1000.0
	ev.App = ev.Host
	if appID != nil && *appID != "" {
		ev.App = *appID
	}
	return ev, true
}

func (d *decoder) caddyRequest(ev *RequestEvent) bool {
	f, ok := d.beginStruct(len(requestFields))
	if !ok {
		return false
	}
	var seen uint32
	ev.Scheme = "http"
	for {
		idx, ok := d.nextField(&f, requestField)
		if !ok {
			return false
		}
		if idx < 0 {
			break
		}
		if seen&(1<<idx) != 0 {
			return false
		}
		seen |= 1 << idx
		var b []byte
		switch idx {
		case 0:
			ev.Method, ok = d.internedString()
		case 1:
			if b, ok = d.stringValue(); ok {
				ev.Path = string(stripQuery(b))
			}
		case 2:
			ev.Host, ok = d.ownedString()
		case 3:
			ev.Protocol, ok = d.internedString()
		case 4:
			ev.ClientIP, ok = d.optString()
		case 5:
			ev.ForwardedIP, ok = d.optString()
		case 6:
			ok = d.caddyTLS(ev)
		case 7:
			ok = d.caddyHeaders(ev)
		}
		if !ok {
			return false
		}
	}
	return seen&requestRequired == requestRequired
}

func (d *decoder) caddyTLS(ev *RequestEvent) bool {
	if d.skipWS() == 'n' {
		d.i++
		return d.literal("ull")
	}
	f, ok := d.beginStruct(len(tlsFields))
	if !ok {
		return false
	}
	var version uint16
	seen := false
	for {
		idx, ok := d.nextField(&f, tlsField)
		if !ok || idx == 0 && seen {
			return false
		}
		if idx < 0 {
			break
		}
		seen = true
		if version, ok = d.u16(); !ok {
			return false
		}
	}
	if !seen {
		return false
	}
	ev.Scheme = "https"
	ev.TLSVersion = tlsVersionName(version)
	return true
}

func (d *decoder) caddyHeaders(ev *RequestEvent) bool {
	f, ok := d.beginStruct(len(headerFields))
	if !ok {
		return false
	}
	var seen uint32
	for {
		idx, ok := d.nextField(&f, headerField)
		if !ok {
			return false
		}
		if idx < 0 {
			return true
		}
		if seen&(1<<idx) != 0 {
			return false
		}
		seen |= 1 << idx
		switch idx {
		case 0:
			ev.UserAgent, ok = d.firstOfSeq()
		case 1:
			ev.Referer, ok = d.firstOfSeq()
		case 2:
			ev.CFConnectingIP, ok = d.firstOfSeq()
		case 3:
			ev.CFCountry, ok = d.firstOfSeq()
		case 4:
			ev.CFCacheStatus, ok = d.firstOfSeq()
		}
		if !ok {
			return false
		}
	}
}

func tlsVersionName(version uint16) *string {
	var name string
	switch version {
	case 769:
		name = "1.0"
	case 770:
		name = "1.1"
	case 771:
		name = "1.2"
	case 772:
		name = "1.3"
	default:
		return nil
	}
	return &name
}

// saturatingInt64 converts like Rust's `as i64`: truncation toward zero,
// clamped to the int64 range, NaN to 0.
func saturatingInt64(f float64) int64 {
	switch {
	case f != f:
		return 0
	case f >= 1<<63:
		return 1<<63 - 1
	case f <= -(1 << 63):
		return -1 << 63
	}
	return int64(f)
}
