package options

import "runtime"

// Palette is the set of terminal colours of sslscan.h (RESET, COL_RED and friends). The zero Palette has no colours.
type Palette struct {
	Reset, Red, Yellow, Blue, Green, Purple, Grey, RedBG string
}

// The default colours were hard to read on Windows, so the C scanner uses lighter ones there.
var (
	unixColours    = Palette{"\x1b[0m", "\x1b[31m", "\x1b[33m", "\x1b[1;34m", "\x1b[32m", "\x1b[35m", "\x1b[1;30m", "\x1b[41m"}
	windowsColours = Palette{"\x1b[0m", "\x1b[91m", "\x1b[93m", "\x1b[1;36m", "\x1b[92m", "\x1b[95m", "\x1b[1;30m", "\x1b[41m"}
)

// SystemColours returns the palette for this system. On Windows, main also needs a console that shows them (see
// internal/term); without one it uses the zero Palette, as the C scanner does.
func SystemColours() Palette {
	if runtime.GOOS == "windows" {
		return windowsColours
	}
	return unixColours
}

// For returns p, or no colours at all after --no-colour.
func (p Palette) For(colour bool) Palette {
	if colour {
		return p
	}
	return Palette{}
}
