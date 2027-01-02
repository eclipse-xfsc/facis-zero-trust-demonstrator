package meshcaller

// maxSPIFFEID bounds a SPIFFE ID, in bytes (SPIFFE ID specification, section 2.3).
const maxSPIFFEID = 2048

// ValidSPIFFEID reports whether s is the SPIFFE ID of a workload, as the SPIFFE ID specification
// (section 2) writes it: "spiffe://", a trust domain of lower-case letters, digits, '.', '-' and
// '_', then a path of one or more segments of letters, digits, '.', '-' and '_', none of them empty,
// "." or "..", and no trailing '/', at most 2048 bytes in all. No port, user info, query or fragment.
// It is stricter than the allow-list check of this package, which takes what Envoy forwards.
func ValidSPIFFEID(s string) bool {
	const scheme = "spiffe://"
	if len(s) > maxSPIFFEID || len(s) <= len(scheme) || s[:len(scheme)] != scheme {
		return false
	}
	rest := s[len(scheme):]
	domain, path := rest, ""
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' {
			domain, path = rest[:i], rest[i:]
			break
		}
	}
	if domain == "" || len(domain) > 255 || path == "" {
		return false
	}
	for i := 0; i < len(domain); i++ {
		if c := domain[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	segment := 0
	for i := 1; i <= len(path); i++ {
		if i == len(path) || path[i] == '/' {
			seg := path[segment+1 : i]
			if seg == "" || seg == "." || seg == ".." {
				return false
			}
			segment = i
			continue
		}
		if c := path[i]; (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}
