package options

import (
	"math"
	"time"
)

// ConnectionSeconds is CONNECTION_SECONDS of sslscan.c: how long one connection may take, beyond 5 timeouts.
const ConnectionSeconds = 60

// The engine turns --timeout and --connect-timeout into deadlines with these methods only, so that every value the
// command line accepts (any int, as atoi gives it) means what it means in C, and nothing overflows a time.Duration.

// ReadTimeout is the limit on each read and write (SO_RCVTIMEO and SO_SNDTIMEO set from --timeout). It is 0 when
// --timeout is 0 or less: C then has no per-read limit (setsockopt with a zero or negative timeval sets none or
// fails), and ConnectionBudget is the only limit. The engine must never use a 0 ReadTimeout as a deadline of now.
func (o *Options) ReadTimeout() time.Duration {
	if o.Timeout <= 0 {
		return 0
	}
	return seconds(int64(o.Timeout))
}

// ConnectionBudget is how long a connection may last after it opened (connection_deadline: CONNECTION_SECONDS plus 5
// times --timeout). As in C, a negative --timeout shortens it; at 0 or less the budget is spent at once and every
// read fails, which is what C does when the deadline is already in the past.
func (o *Options) ConnectionBudget() time.Duration {
	return seconds(ConnectionSeconds + 5*int64(o.Timeout))
}

// DialTimeout is the limit on opening a TCP connection (the select() timeout of tcpConnectSocket). It is never 0,
// since a net.Dialer reads 0 as no limit: for --connect-timeout=0 or less it is 1 ns, so the connection times out at
// once, as select() with a zero timeout does (C fails a negative one with "select: Invalid argument").
func (o *Options) DialTimeout() time.Duration {
	if o.ConnectTimeout <= 0 {
		return time.Nanosecond
	}
	return seconds(int64(o.ConnectTimeout))
}

// seconds converts n seconds to a Duration, saturating instead of overflowing.
func seconds(n int64) time.Duration {
	const most = math.MaxInt64 / int64(time.Second)
	switch {
	case n > most:
		return math.MaxInt64
	case n < -most:
		return math.MinInt64
	}
	return time.Duration(n) * time.Second
}
