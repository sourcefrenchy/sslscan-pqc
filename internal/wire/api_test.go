package wire

import (
	"io"
	"testing"
	"time"
)

// The declarations M2's tasks share (plan, Task 11). A change here needs the lead and a line in the plan.
var (
	_ func(Version) string                                  = Version.Name
	_ func(BS, int) byte                                    = BS.Byte
	_ func(io.Reader) (BS, error)                           = ReadRecord
	_ func(io.Reader) (BS, error)                           = ReadServerHello
	_ func(BS) bool                                         = HasTLS13
	_ func(string, bool) *Extensions                        = NewExtensions
	_ func(*Extensions)                                     = (*Extensions).AddTLSv13
	_ func(*Extensions, Version)                            = (*Extensions).AddSupportedGroups
	_ func(*Extensions, []byte, []byte)                     = (*Extensions).AddDefaultKeyShare
	_ func(*Extensions, []byte)                             = (*Extensions).Add
	_ func(*Extensions) []byte                              = (*Extensions).Bytes
	_ func(Version, []uint16, *Extensions, [64]byte) []byte = MakeClientHello
	_ func(Version) []uint16                                = CiphersuiteListAll
	_ func() []uint16                                       = CiphersuiteListTLS13
	_ []uint16                                              = EphemeralSuites
	_ func() []Missing                                      = MissingCiphersuites
	_ func(*MissingState, Version) []uint16                 = (*MissingState).List
	_ func(*MissingState, uint16, Version)                  = (*MissingState).Mark
	_ func(uint16) (string, int)                            = ResolveCipherID
	_ func() []byte                                         = SSLv2ClientHello
	_ func(time.Time) [3][]byte                             = SSLv3ClientHello
	_ func(Version) []byte                                  = HeartbleedHello
	_ func(Version) []byte                                  = HeartbeatRequest

	_ func(*OpenSSLHello) ([]byte, error)             = (*OpenSSLHello).Marshal
	_ func(Profile) []uint16                          = Profile.Ciphers
	_ func(Profile) []uint16                          = Profile.Groups
	_ func(Profile) []uint16                          = Profile.DefaultKeyShares
	_ func(Profile) []string                          = ClientCipherNames
	_ func(uint16) (CipherInfo, bool)                 = OpenSSLCipher
	_ func(uint16) (GroupInfo, bool)                  = OpenSSLGroup
	_ error                                           = (*Alert)(nil)
	_ func(*ServerHello) uint16                       = (*ServerHello).SelectedVersion
	_ func(*ServerHello) (uint16, []byte, bool)       = (*ServerHello).KeyShare
	_ func(io.Reader, bool) (*Flight, error)          = ReadFlight
	_ func([]byte, string) (ServerKeyExchange, error) = ParseServerKeyExchange
	_ func([]byte) (string, error)                    = LeafKeyAlgorithm
)

func TestDeclarations(t *testing.T) {
	if [...]Version{TLS10, TLS11, TLS12, TLS13} != [...]Version{0, 1, 2, 3} {
		t.Error("Version constants are not C's TLSv1_0..TLSv1_3")
	}
	if [...]Profile{ProfileTLS10, ProfileTLS11, ProfileTLS12, ProfileTLS13, ProfileAny} != [...]Profile{0, 1, 2, 3, 4} {
		t.Error("Profile constants out of order")
	}
	if [...]GroupKind{GroupEC, GroupX25519, GroupX448, GroupDH, GroupKEM} != [...]GroupKind{0, 1, 2, 3, 4} {
		t.Error("GroupKind constants out of order")
	}
	_ = Missing{ID: 0, Name: "", Bits: 0, Check: 0}
	_ = KeyShare{Group: 0, Public: nil}
	_ = OpenSSLHello{Profile: ProfileAny, SNI: "", Ciphers: nil, TLS13Ciphers: nil, MinVersion: 0, MaxVersion: 0,
		FallbackSCSV: false, Compression: false, Bugs: false, KeyShares: nil, Cookie: nil, Random: nil, SessionID: nil}
	_ = CipherInfo{ID: 0, Name: "", IANAName: "", Bits: 0, Kx: "", Auth: ""}
	_ = GroupInfo{ID: 0, Name: "", Curve: "", Bits: 0, Kind: GroupEC}
	_ = Alert{Level: 0, Description: 0}
	_ = Extension{Type: 0, Data: nil}
	_ = ServerHello{Version: 0, Cipher: 0, Compression: 0, SessionID: nil, Extensions: nil, HRR: false}
	_ = Flight{Hello: nil, Certificates: nil, KeyExchange: nil, CertificateRequest: false, Done: false}
	_ = ServerKeyExchange{NamedCurve: 0, DHBits: 0}
}
