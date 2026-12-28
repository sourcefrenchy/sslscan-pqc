package kex

import (
	"io"
	"testing"
)

// The declarations M2's tasks share (plan, Task 11). A change here needs the lead and a line in the plan.
var (
	_ func(uint16, io.Reader) (*Share, error) = Generate
	_ func(*Share) []byte                     = (*Share).Public
	_ func(*Share, []byte) error              = (*Share).Agree
)

func TestDeclarations(t *testing.T) {
	_ = Share{Group: 0}
}
