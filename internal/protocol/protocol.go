package protocol

// ValidContainerName reports whether name is a container name that Podman
// accepts and that Sentinel also uses for file names: 1 to 128 ASCII letters,
// digits, `.`, `-` or `_`, starting with a letter or digit (so never `.` or
// `..`).
func ValidContainerName(name string) bool {
	if name == "" || len(name) > 128 || !isASCIIAlphanumeric(name[0]) {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlphanumeric(c) && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isASCIIAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// SelectProtocol returns the highest protocol version in both ranges. It
// reports false when a range is invalid or the ranges do not overlap.
func SelectProtocol(localMin, localMax, remoteMin, remoteMax uint32) (uint32, bool) {
	if localMin == 0 || remoteMin == 0 || localMin > localMax || remoteMin > remoteMax {
		return 0, false
	}
	minimum := max(localMin, remoteMin)
	maximum := min(localMax, remoteMax)
	if minimum > maximum {
		return 0, false
	}
	return maximum, true
}

// IntersectCapabilities returns the supported capabilities that are both
// granted and advertised, in the order of supported and without duplicates.
// The result is never nil.
func IntersectCapabilities(granted, advertised, supported []string) []string {
	grantedSet := toSet(granted)
	advertisedSet := toSet(advertised)
	selected := make(map[string]struct{})
	result := []string{}
	for _, capability := range supported {
		if _, ok := grantedSet[capability]; !ok {
			continue
		}
		if _, ok := advertisedSet[capability]; !ok {
			continue
		}
		if _, ok := selected[capability]; ok {
			continue
		}
		selected[capability] = struct{}{}
		result = append(result, capability)
	}
	return result
}

func toSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}
