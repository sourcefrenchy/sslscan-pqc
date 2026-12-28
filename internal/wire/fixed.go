package wire

import "time"

// SSLv2ClientHello is the fixed SSLv2 ClientHello of runSSLv2Test.
func SSLv2ClientHello() []byte {
	return nil // TODO(Task 13)
}

// SSLv3ClientHello is what runSSLv3Test sends, in its three send() calls; now gives the gmt_unix_time bytes.
func SSLv3ClientHello(now time.Time) [3][]byte {
	return [3][]byte{} // TODO(Task 13)
}

// HeartbleedHello is the ClientHello of testHeartbleed for v.
func HeartbleedHello(v Version) []byte {
	return nil // TODO(Task 13)
}

// HeartbeatRequest is the heartbeat request of testHeartbleed for v.
func HeartbeatRequest(v Version) []byte {
	return nil // TODO(Task 13)
}
