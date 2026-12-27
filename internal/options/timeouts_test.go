package options

import (
	"fmt"
	"math"
	"testing"
	"time"
)

// --timeout and --connect-timeout take any int, as atoi gives it; the limits keep C's meaning without overflowing.
func TestTimeouts(t *testing.T) {
	most := time.Duration(math.MaxInt64)
	tests := []struct {
		timeout, connect   int
		read, budget, dial time.Duration
	}{
		{3, 75, 3 * time.Second, 75 * time.Second, 75 * time.Second},                       // The defaults.
		{0, 0, 0, 60 * time.Second, time.Nanosecond},                                       // No per-read limit; a connect that times out at once.
		{-1, -1, 0, 55 * time.Second, time.Nanosecond},                                     // As in C, a negative --timeout shortens the budget.
		{-12, 5, 0, 0, 5 * time.Second},                                                    // The budget is spent at once.
		{-2147483648, -2147483648, 0, math.MinInt64, time.Nanosecond},                      // 5 × timeout would overflow.
		{2147483647, 2147483647, 2147483647 * time.Second, most, 2147483647 * time.Second}, // 5 × timeout would overflow.
	}
	for _, tc := range tests {
		o := parse(t, fmt.Sprintf("--timeout=%d", tc.timeout), fmt.Sprintf("--connect-timeout=%d", tc.connect), "h")
		if o.Timeout != tc.timeout || o.ConnectTimeout != tc.connect {
			t.Fatalf("parsed %d and %d", o.Timeout, o.ConnectTimeout)
		}
		if got := o.ReadTimeout(); got != tc.read {
			t.Errorf("--timeout=%d: ReadTimeout %v, want %v", tc.timeout, got, tc.read)
		}
		if got := o.ConnectionBudget(); got != tc.budget {
			t.Errorf("--timeout=%d: ConnectionBudget %v, want %v", tc.timeout, got, tc.budget)
		}
		if got := o.DialTimeout(); got != tc.dial || got <= 0 {
			t.Errorf("--connect-timeout=%d: DialTimeout %v, want %v", tc.connect, got, tc.dial)
		}
	}
	if seconds(math.MaxInt64) != most || seconds(math.MinInt64) != math.MinInt64 {
		t.Error("seconds does not saturate")
	}
}

// The connection deadline is never before the start, and the largest budget doesn't wrap around.
func TestConnectionDeadline(t *testing.T) {
	start := time.Now()
	for _, tc := range []struct {
		timeout int
		want    time.Time
	}{
		{3, start.Add(75 * time.Second)},
		{-12, start},
		{math.MinInt32, start}, // The budget is spent at once; it never means no limit.
		{-13, start},
	} {
		o := parse(t, fmt.Sprintf("--timeout=%d", tc.timeout), "h")
		if got := o.ConnectionDeadline(start); !got.Equal(tc.want) {
			t.Errorf("--timeout=%d: deadline %v after the start, want %v", tc.timeout, got.Sub(start), tc.want.Sub(start))
		}
	}
	for _, timeout := range []int{math.MinInt32, -13} {
		if o := parse(t, fmt.Sprintf("--timeout=%d", timeout), "h"); o.ConnectionBudget() > 0 {
			t.Errorf("--timeout=%d: budget %v, want 0 or less", timeout, o.ConnectionBudget())
		}
	}
	o := parse(t, fmt.Sprintf("--timeout=%d", math.MaxInt32), "h")
	got := o.ConnectionDeadline(start)
	if !got.After(start) || got.Year() < start.Year()+290 {
		t.Errorf("--timeout=%d: deadline %v, want about 292 years after %v", math.MaxInt32, got, start)
	}
}
