package wire

// Version is one of C's TLSv1_0..TLSv1_3 (sslscan.h).
type Version int

// The TLS versions of sslscan.h, in C's order.
const (
	TLS10 Version = iota
	TLS11
	TLS12
	TLS13
)

// Name is getPrintableTLSName: "TLSv1.0".."TLSv1.3", else "Unknown".
func (v Version) Name() string {
	return "" // TODO(Task 13)
}
