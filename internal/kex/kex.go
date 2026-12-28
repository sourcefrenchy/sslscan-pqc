// Package kex makes the client's key shares for TLS 1.3 and the group probes, and derives the TLS 1.3 shared
// secret where OpenSSL's client would, to tell whether it would accept the server's share.
package kex

import (
	"errors"
	"io"
)

// Share is a client key share for one group.
type Share struct {
	Group uint16
	// TODO(Task 15): the private part.
}

// Generate makes a key share for group with randomness from rand. It knows every group id of testSupportedGroups
// and of wire.Profile.Groups.
func Generate(group uint16, rand io.Reader) (*Share, error) {
	return nil, errors.ErrUnsupported // TODO(Task 15)
}

// Public returns the bytes of the key_share entry.
func (s *Share) Public() []byte {
	return nil // TODO(Task 15)
}

// Agree derives the TLS 1.3 shared secret with the server's share, and fails where OpenSSL's client fails.
func (s *Share) Agree(serverShare []byte) error {
	return errors.ErrUnsupported // TODO(Task 15)
}
