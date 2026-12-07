package parser

// traefikFields lists the Traefik JSON keys the parser reads, in the field
// order of the Rust struct (which also fixes the array form).
var traefikFields = [...]string{
	"StartUTC",
	"RequestMethod",
	"RequestPath",
	"RequestHost",
	"DownstreamStatus",
	"RequestContentSize",
	"DownstreamContentSize",
	"Duration",
	"RequestProtocol",
	"RequestScheme",
	"TLSVersion",
	"ClientHost",
	"RouterName",
	"request_User-Agent",
	"request_Referer",
	"request_X-Forwarded-For",
	"request_Cf-Connecting-Ip",
	"request_Cf-Ipcountry",
	"request_Cf-Cache-Status",
}

const traefikRequired = 1<<0 | 1<<1 | 1<<2 | 1<<3 | 1<<4 | 1<<7 | 1<<8 | 1<<9 | 1<<12

func traefikField(key []byte) int { return fieldIndex(traefikFields[:], key) }

func fieldIndex(names []string, key []byte) int {
	for i, n := range names {
		if string(key) == n {
			return i
		}
	}
	return -1
}

// ParseTraefik parses one Traefik JSON access-log line. It fails on malformed
// JSON, missing fields, an unparseable StartUTC, or a RouterName that is not a
// Coolify app router (such as api@internal), so Traefik's own traffic is not
// attributed to an app.
func ParseTraefik(line []byte) (RequestEvent, bool) {
	d := decoder{b: line}
	ev, ok := d.traefik()
	if !ok || !d.end() {
		return RequestEvent{}, false
	}
	return ev, true
}

func (d *decoder) traefik() (RequestEvent, bool) {
	var ev RequestEvent
	f, ok := d.beginStruct(len(traefikFields))
	if !ok {
		return ev, false
	}
	var seen uint32
	var duration int64
	for {
		idx, ok := d.nextField(&f, traefikField)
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
		var b []byte
		switch idx {
		case 0:
			if b, ok = d.stringValue(); ok {
				ev.TsMs, ok = parseRFC3339Millis(b)
			}
		case 1:
			ev.Method, ok = d.internedString()
		case 2:
			if b, ok = d.stringValue(); ok {
				ev.Path = string(stripQuery(b))
			}
		case 3:
			ev.Host, ok = d.ownedString()
		case 4:
			ev.Status, ok = d.u16()
		case 5:
			ev.BytesIn, ok = d.u64()
		case 6:
			ev.BytesOut, ok = d.u64()
		case 7:
			duration, ok = d.i64()
		case 8:
			ev.Protocol, ok = d.internedString()
		case 9:
			ev.Scheme, ok = d.internedString()
		case 10:
			ev.TLSVersion, ok = d.optString()
		case 11:
			ev.ClientIP, ok = d.optString()
		case 12:
			if b, ok = d.stringValue(); ok {
				b, ok = parseAppUUID(b)
				ev.App = string(b)
			}
		case 13:
			ev.UserAgent, ok = d.optString()
		case 14:
			ev.Referer, ok = d.optString()
		case 15:
			ev.ForwardedIP, ok = d.optString()
		case 16:
			ev.CFConnectingIP, ok = d.optString()
		case 17:
			ev.CFCountry, ok = d.optString()
		case 18:
			ev.CFCacheStatus, ok = d.optString()
		}
		if !ok {
			return ev, false
		}
	}
	if seen&traefikRequired != traefikRequired {
		return ev, false
	}
	ev.DurationMs = float64(duration) / 1_000_000.0
	return ev, true
}

func (d *decoder) ownedString() (string, bool) {
	b, ok := d.stringValue()
	return string(b), ok
}

func (d *decoder) internedString() (string, bool) {
	b, ok := d.stringValue()
	return intern(b), ok
}
