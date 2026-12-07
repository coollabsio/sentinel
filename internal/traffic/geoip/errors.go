package geoip

import "errors"

// Kind classifies an Error the way the Rust TrafficError variants did.
type Kind int

const (
	// KindIO is a local filesystem failure. It stops the source chain: the
	// next source would fail the same way after another long download.
	KindIO Kind = iota
	// KindDownload is a failed or refused HTTP fetch.
	KindDownload
	// KindDecompress is a body that does not unpack to a database.
	KindDecompress
	// KindGeoIP is a database that does not map, or no source at all.
	KindGeoIP
)

var kindPrefix = [...]string{KindIO: "io", KindDownload: "download", KindDecompress: "decompress", KindGeoIP: "geoip"}

// Error is a GeoIP failure. Its text never holds an unredacted license key.
type Error struct {
	Kind Kind
	Msg  string
	Err  error
}

func (e *Error) Error() string { return kindPrefix[e.Kind] + ": " + e.Msg }

func (e *Error) Unwrap() error { return e.Err }

// IsIO reports whether err is a local I/O failure.
func IsIO(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == KindIO
}

func ioError(err error) error { return &Error{Kind: KindIO, Msg: err.Error(), Err: err} }
