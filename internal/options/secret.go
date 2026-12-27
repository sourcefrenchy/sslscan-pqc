package options

import "fmt"

// Secret is a string that is never printed: fmt, %v of a struct that holds it, and encoding/json all show
// "[redacted]". string(s) gives the value to the code that needs it.
type Secret string

const redacted = "[redacted]"

func (s Secret) String() string   { return redacted }
func (s Secret) GoString() string { return redacted }

// Format makes every verb, including %x and %q, print "[redacted]".
func (s Secret) Format(f fmt.State, verb rune) { fmt.Fprint(f, redacted) }

// MarshalText keeps the value out of JSON, XML and other encodings.
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
