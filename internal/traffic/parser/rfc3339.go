package parser

// parseRFC3339Millis parses a timestamp the way the Rust time crate's Rfc3339
// format does and returns milliseconds since the UNIX epoch, truncated toward
// zero. Accepted: four-digit year, any single byte between date and time, an
// optional fraction of one or more digits (digits past nanoseconds are
// dropped), Z or z or a +hh:mm/-hh:mm offset with hh <= 23, and second 60
// when it lands on the last second of a UTC month.
func parseRFC3339Millis(s []byte) (int64, bool) {
	p := s
	digits := func(n int) (int, bool) {
		if len(p) < n {
			return 0, false
		}
		v := 0
		for _, c := range p[:n] {
			if !isDigit(c) {
				return 0, false
			}
			v = v*10 + int(c-'0')
		}
		p = p[n:]
		return v, true
	}
	lit := func(c byte) bool {
		if len(p) == 0 || p[0] != c {
			return false
		}
		p = p[1:]
		return true
	}

	year, ok := digits(4)
	if !ok || !lit('-') {
		return 0, false
	}
	month, ok := digits(2)
	if !ok || !lit('-') {
		return 0, false
	}
	day, ok := digits(2)
	if !ok || len(p) == 0 {
		return 0, false
	}
	p = p[1:]
	hour, ok := digits(2)
	if !ok || !lit(':') {
		return 0, false
	}
	minute, ok := digits(2)
	if !ok || !lit(':') {
		return 0, false
	}
	second, ok := digits(2)
	if !ok {
		return 0, false
	}
	nano := int64(0)
	if lit('.') {
		if len(p) == 0 || !isDigit(p[0]) {
			return 0, false
		}
		for mul := int64(100_000_000); len(p) > 0 && isDigit(p[0]); mul /= 10 {
			nano += int64(p[0]-'0') * mul
			p = p[1:]
		}
	}
	offset := 0
	if !lit('Z') && !lit('z') {
		sign := 1
		switch {
		case lit('-'):
			sign = -1
		case lit('+'):
		default:
			return 0, false
		}
		oh, ok := digits(2)
		if !ok || oh > 23 || !lit(':') {
			return 0, false
		}
		om, ok := digits(2)
		if !ok || om > 59 {
			return 0, false
		}
		offset = sign * (oh*3600 + om*60)
	}
	if len(p) > 0 {
		return 0, false
	}

	leap := second == 60
	if leap {
		second, nano = 59, 999_999_999
	}
	if month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month) ||
		hour > 23 || minute > 59 || second > 59 {
		return 0, false
	}
	secs := daysFromCivil(int64(year), int64(month), int64(day))*86400 +
		int64(hour*3600+minute*60+second) - int64(offset)
	if leap && !isLastSecondOfUTCMonth(secs) {
		return 0, false
	}
	ms := secs*1000 + nano/1_000_000
	if secs < 0 && nano%1_000_000 != 0 {
		ms++
	}
	return ms, true
}

func isLastSecondOfUTCMonth(secs int64) bool {
	days := floorDiv(secs, 86400)
	if secs-days*86400 != 86399 {
		return false
	}
	y, m, d := civilFromDays(days)
	return y >= -9999 && y <= 9999 && d == int64(daysInMonth(int(y), int(m)))
}

func daysInMonth(year, month int) int {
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

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

// daysFromCivil counts days from 1970-01-01 to a proleptic Gregorian date.
func daysFromCivil(y, m, d int64) int64 {
	if m <= 2 {
		y--
	}
	era := floorDiv(y, 400)
	yoe := y - era*400
	doy := (153*((m+9)%12)+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}

func civilFromDays(z int64) (y, m, d int64) {
	z += 719468
	era := floorDiv(z, 146097)
	doe := z - era*146097
	yoe := (doe - doe/1460 + doe/36524 - doe/146096) / 365
	doy := doe - (365*yoe + yoe/4 - yoe/100)
	mp := (5*doy + 2) / 153
	d = doy - (153*mp+2)/5 + 1
	m = mp + 3
	if mp >= 10 {
		m = mp - 9
	}
	y = yoe + era*400
	if m <= 2 {
		y++
	}
	return y, m, d
}
