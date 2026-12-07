package geoip

// Location is what a GeoIP lookup resolved for one IP address. A nil field
// is absent, which differs from present-but-empty (Rust `Option<String>`).
type Location struct {
	// Country is the ISO 3166-1 alpha-2 country code.
	Country *string
	// Subdivision is the English subdivision name, else its ISO 3166-2 code.
	Subdivision *string
	// City is the English city name.
	City *string
	Lat  *float64
	Lon  *float64
}
