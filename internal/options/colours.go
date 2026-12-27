package options

import "runtime"

// Palette is the set of terminal colours of sslscan.h (RESET, COL_RED and friends).
type Palette struct {
	Reset, Red, Yellow, Blue, Green, Purple, Grey, RedBG string
}

// The default colours were hard to read on Windows, so the C scanner uses lighter ones there.
var (
	unixColours    = Palette{"\x1b[0m", "\x1b[31m", "\x1b[33m", "\x1b[1;34m", "\x1b[32m", "\x1b[35m", "\x1b[1;30m", "\x1b[41m"}
	windowsColours = Palette{"\x1b[0m", "\x1b[91m", "\x1b[93m", "\x1b[1;36m", "\x1b[92m", "\x1b[95m", "\x1b[1;30m", "\x1b[41m"}
)

// Colours is the palette for this system.
var Colours = func() Palette {
	if runtime.GOOS == "windows" {
		return windowsColours
	}
	return unixColours
}()

// ColoursFor returns Colours, or no colours at all after --no-colour.
func ColoursFor(colour bool) Palette {
	if colour {
		return Colours
	}
	return Palette{}
}
