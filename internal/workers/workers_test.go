package workers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Ported from tests/test_workers.c: the order of the output, every way in which a job can fail, being stopped, and
// leaks. A goroutine can't exit() or be killed by a signal as C's child processes can; their counterparts here are
// runtime.Goexit, a panic and the time limit.

type log struct {
	t                   *testing.T
	next                int
	calls               []int
	ok, failed, without int
	problems            map[int]string
	panics              map[int]any
}

func newLog(t *testing.T) *log {
	return &log{t: t, problems: map[int]string{}, panics: map[int]any{}}
}

func (l *log) done(check func(i int, r *Result)) func(int, *Result) {
	return func(i int, r *Result) {
		if i < l.next {
			l.t.Errorf("done(%d) after done(%d)", i, l.next-1)
		}
		l.next = i + 1
		l.calls = append(l.calls, i)
		switch {
		case r == nil:
			l.without++
		case r.Problem != "":
			l.failed++
			l.problems[i] = r.Problem
			l.panics[i] = r.Panic
		default:
			l.ok++
		}
		if check != nil {
			check(i, r)
		}
	}
}

func text(t *testing.T, r *Result, s Stream) string {
	t.Helper()
	b, ok := r.Output.Text(s, 1<<20)
	if !ok {
		t.Errorf("stream %d can't be read", s)
	}
	return string(b)
}

// noLeaks checks that the goroutines of a run have ended.
func noLeaks(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("%d goroutines left over", n-before)
	}
}

func TestMany(t *testing.T) {
	for _, spool := range []bool{true, false} {
		t.Run(fmt.Sprint("spool=", spool), func(t *testing.T) {
			if !spool {
				old := createSpool
				createSpool = func() (*os.File, error) { return nil, errors.New("no temporary directory") }
				defer func() { createSpool = old }()
			}
			before := runtime.NumGoroutine()
			l := newLog(t)
			var running, most atomic.Int32
			stored := 0
			jobs := Jobs{
				Count:    1000,
				Parallel: 32,
				Needed:   func(i int) bool { return i%10 != 3 },
				Work: func(ctx context.Context, i int, out *Output) int {
					n := running.Add(1)
					defer running.Add(-1)
					for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
					}
					if i == 0 {
						time.Sleep(1500 * time.Millisecond) // Holds back the output of the others.
					}
					fmt.Fprintf(out.Stdout, "out %d", i)
					fmt.Fprintf(out.Stderr, "err %d", i)
					fmt.Fprintf(out.XML, "xml %d", i)
					for range 500 {
						fmt.Fprintf(out.JSON, "json %d\n", i)
					}
					return i % 4
				},
			}
			jobs.Done = l.done(func(i int, r *Result) {
				if r == nil {
					if i%10 != 3 {
						t.Errorf("job %d without a result", i)
					}
					return
				}
				for s, name := range []string{"out", "err", "xml"} {
					if got, want := text(t, r, Stream(s)), fmt.Sprintf("%s %d", name, i); got != want {
						t.Errorf("job %d: %q, want %q", i, got, want)
					}
				}
				want := strings.Repeat(fmt.Sprintf("json %d\n", i), 500)
				if got := text(t, r, JSON); got != want {
					t.Errorf("job %d: JSON of %d bytes", i, len(got))
				}
				if _, ok := r.Output.Text(JSON, 100); ok {
					t.Errorf("job %d: JSON is larger than 100 bytes", i)
				}
				var b bytes.Buffer
				if err := r.Output.Copy(Stdout, &b); err != nil || b.String() != fmt.Sprintf("out %d", i) {
					t.Errorf("job %d: Copy: %q, %v", i, b.String(), err)
				}
				if r.Output.file != nil {
					stored++
				}
				if r.Value != i%4 || r.Started.IsZero() {
					t.Errorf("job %d: %+v", i, r)
				}
			})
			failed, unfinished := Run(jobs)
			if failed != 0 || unfinished != 0 || l.ok != 900 || l.without != 100 || l.failed != 0 || l.next != 1000 {
				t.Errorf("failed %d, unfinished %d, %d ok, %d without, %d failed", failed, unfinished, l.ok, l.without, l.failed)
			}
			// Job 0 holds back the others, whose output waits in the spool if there is one.
			if spool && stored < 800 || !spool && stored != 0 {
				t.Errorf("%d outputs were stored in the spool", stored)
			}
			if most.Load() > 32 {
				t.Errorf("%d jobs ran at once", most.Load())
			}
			noLeaks(t, before)
		})
	}
}

// Review Focus 4: job 2 of 3 panics, and jobs 1 and 3 keep their output.
func TestPanic(t *testing.T) {
	l := newLog(t)
	var outputs []string
	jobs := Jobs{
		Count:    3,
		Parallel: 3,
		Needed:   func(int) bool { return true },
		Work: func(ctx context.Context, i int, out *Output) int {
			fmt.Fprintf(out.Stdout, "host %d", i+1)
			if i == 1 {
				lengths := []int{1, 2}
				_ = lengths[i*2] // Out of range: a runtime error, as a parser's bug would be.
			}
			return 0
		},
	}
	jobs.Done = l.done(func(i int, r *Result) { outputs = append(outputs, text(t, r, Stdout)) })
	failed, unfinished := Run(jobs)
	if failed != 1 || unfinished != 0 || l.ok != 2 {
		t.Errorf("failed %d, unfinished %d, ok %d", failed, unfinished, l.ok)
	}
	if l.problems[1] != ProblemCrashed {
		t.Errorf("problem %q", l.problems[1])
	}
	if _, ok := l.panics[1].(runtime.Error); !ok {
		t.Errorf("panic %v", l.panics[1])
	}
	if strings.Join(outputs, "|") != "host 1|host 2|host 3" {
		t.Errorf("outputs %q", outputs)
	}
}

func TestFail(t *testing.T) {
	l := newLog(t)
	problems := map[int]string{0: "its process exited early", 1: "its process exited early", 2: "its process exited early",
		3: ProblemCrashed, 4: ProblemCrashed}
	jobs := Jobs{
		Count:    8,
		Parallel: 4,
		Needed:   func(int) bool { return true },
		Work: func(ctx context.Context, i int, out *Output) int {
			switch i {
			case 0:
				fmt.Fprint(out.Stdout, "partial")
				runtime.Goexit()
			case 1:
				return -1
			case 2:
				return ValueMax + 1
			case 3:
				panic(nil)
			case 4:
				panic("x")
			}
			fmt.Fprint(out.Stdout, "fine")
			return ValueMax
		},
	}
	jobs.Done = l.done(func(i int, r *Result) {
		if r.Problem != problems[i] {
			t.Errorf("job %d: %q, want %q", i, r.Problem, problems[i])
		}
		want := ""
		switch {
		case i == 0:
			want = "partial"
		case i >= 5:
			want = "fine"
			if r.Value != ValueMax {
				t.Errorf("job %d: value %d", i, r.Value)
			}
		}
		if got := text(t, r, Stdout); got != want {
			t.Errorf("job %d: %q, want %q", i, got, want)
		}
	})
	if failed, _ := Run(jobs); failed != 5 || l.ok != 3 || l.failed != 5 {
		t.Errorf("failed %d, ok %d", failed, l.ok)
	}
}

// A job that never ends doesn't hold up the others for ever (Review Focus 2), whether or not it notices that its
// context ends; and what it writes after its time is up is not kept.
func TestSlow(t *testing.T) {
	for _, obeys := range []bool{true, false} {
		t.Run(fmt.Sprint("obeys=", obeys), func(t *testing.T) {
			l := newLog(t)
			release := make(chan struct{})
			wrote := make(chan struct{})
			finished := make([]time.Time, 3)
			start := time.Now()
			jobs := Jobs{
				Count:    3,
				Parallel: 2,
				Limit:    300 * time.Millisecond,
				Needed:   func(int) bool { return true },
				Work: func(ctx context.Context, i int, out *Output) int {
					if i == 0 {
						fmt.Fprint(out.Stdout, "before")
						if obeys {
							<-ctx.Done()
						} else {
							<-release
						}
						_, err := fmt.Fprint(out.Stdout, "after")
						if err == nil {
							t.Error("a write after the time limit worked")
						}
						close(wrote)
					}
					return 0
				},
			}
			jobs.Done = l.done(func(i int, r *Result) {
				finished[i] = time.Now()
				if i == 0 && text(t, r, Stdout) != "before" {
					t.Errorf("job 0: %q", text(t, r, Stdout))
				}
			})
			failed, _ := Run(jobs)
			if failed != 1 || l.ok != 2 || l.problems[0] != ProblemTooLong {
				t.Errorf("failed %d, ok %d, problems %v", failed, l.ok, l.problems)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
			close(release)
			select {
			case <-wrote:
			case <-time.After(5 * time.Second):
				t.Error("job 0 never ran")
			}
		})
	}
}

// Stopped (by Ctrl-C in sslscan): the jobs that finished before it are handed over, the others are counted.
func TestStop(t *testing.T) {
	before := runtime.NumGoroutine()
	l := newLog(t)
	stop := make(chan struct{})
	start := time.Now()
	jobs := Jobs{
		Count:    10,
		Parallel: 4,
		Stop:     stop,
		Needed:   func(int) bool { return true },
		Work: func(ctx context.Context, i int, out *Output) int {
			if i >= 3 {
				if i == 3 {
					time.Sleep(300 * time.Millisecond)
					close(stop)
				}
				<-ctx.Done()
			}
			return 0
		},
	}
	jobs.Done = l.done(nil)
	failed, unfinished := Run(jobs)
	if failed != 0 || unfinished != 7 || l.ok != 3 || l.failed != 0 || fmt.Sprint(l.calls) != "[0 1 2]" {
		t.Errorf("failed %d, unfinished %d, calls %v", failed, unfinished, l.calls)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("too slow")
	}
	noLeaks(t, before)
}

// A job that finished behind one that is still running is kept when it is stopped; jobs without a process aren't
// counted.
func TestStopKeepsFinished(t *testing.T) {
	l := newLog(t)
	stop := make(chan struct{})
	jobs := Jobs{
		Count:    4,
		Parallel: 2,
		Stop:     stop,
		Needed:   func(i int) bool { return i != 2 },
		Work: func(ctx context.Context, i int, out *Output) int {
			if i == 0 {
				<-ctx.Done()
			} else {
				fmt.Fprint(out.Stdout, "done ", i)
				if i == 3 {
					close(stop)
				}
			}
			return 0
		},
	}
	jobs.Done = l.done(func(i int, r *Result) {
		if r != nil && text(t, r, Stdout) != fmt.Sprint("done ", i) {
			t.Errorf("job %d: %q", i, text(t, r, Stdout))
		}
	})
	_, unfinished := Run(jobs)
	if unfinished != 1 || fmt.Sprint(l.calls) != "[1 3]" {
		t.Errorf("unfinished %d, calls %v", unfinished, l.calls)
	}
}

// When STDOUT and STDERR are the same file, what goes to them stays in order.
func TestTogether(t *testing.T) {
	old := sameOutput
	sameOutput = func() bool { return true }
	defer func() { sameOutput = old }()
	var got string
	Run(Jobs{
		Count:    1,
		Parallel: 1,
		Needed:   func(int) bool { return true },
		Work: func(ctx context.Context, i int, out *Output) int {
			fmt.Fprint(out.Stdout, "1")
			fmt.Fprint(out.Stderr, "2")
			fmt.Fprint(out.Stdout, "3")
			return 0
		},
		Done: func(i int, r *Result) { got = text(t, r, Stdout) + "|" + text(t, r, Stderr) },
	})
	if got != "123|" {
		t.Errorf("%q", got)
	}
}

func TestNone(t *testing.T) {
	called := false
	failed, unfinished := Run(Jobs{Count: 0, Parallel: 4, Needed: func(int) bool { return true },
		Work: func(context.Context, int, *Output) int { called = true; return 0 }, Done: func(int, *Result) { called = true }})
	if failed != 0 || unfinished != 0 || called {
		t.Errorf("%d %d %v", failed, unfinished, called)
	}
}

// STDOUT and STDERR must differ in the tests, or they are kept together (as in tests/test_workers.c, which sends
// STDOUT to a file).
func TestMain(m *testing.M) {
	sameOutput = func() bool { return false }
	os.Exit(m.Run())
}

func TestSameOutput(t *testing.T) {
	dir := t.TempDir()
	a, err := os.Create(dir + string(os.PathSeparator) + "a")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := os.Create(dir + string(os.PathSeparator) + "b")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	os.Stdout, os.Stderr = a, b
	different := isSameOutput()
	os.Stderr = a
	same := isSameOutput()
	os.Stdout, os.Stderr = oldOut, oldErr
	if different || !same {
		t.Errorf("different files: %v, the same file: %v", different, same)
	}
}

// Two different pipes are different files, also on Windows, where os.SameFile is true for any two pipes.
func TestSameOutputPipes(t *testing.T) {
	r1, w1, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r1.Close()
	defer w1.Close()
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	defer w2.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	os.Stdout, os.Stderr = w1, w2
	different := isSameOutput()
	os.Stdout, os.Stderr = oldOut, oldErr
	if different {
		t.Error("two different pipes are the same output")
	}
}

type fakeInfo struct {
	os.FileInfo
	mode os.FileMode
}

func (f fakeInfo) Mode() os.FileMode { return f.mode }

// What Windows reports for pipes, the console and NUL, without a volume or file index. NUL is a character device as
// the console is, but has no console mode, so with NUL on one side the two are not the same.
func TestSameFileWindows(t *testing.T) {
	pipe := fakeInfo{mode: os.ModeNamedPipe}
	console := fakeInfo{mode: os.ModeDevice | os.ModeCharDevice}
	file, err := os.Stat(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		a, b     os.FileInfo
		consoles bool
		want     bool
	}{
		{"two pipes", pipe, pipe, false, false},
		{"pipe and console", pipe, console, true, false},
		{"console", console, console, true, true},
		{"NUL and console", console, console, false, false},
		{"file and pipe", file, pipe, false, false},
		{"file and console", console, file, true, false},
	} {
		if got := sameFile("windows", c.a, c.b, c.consoles); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// One value sent on Stop stops the run, as closing it does.
func TestStopSent(t *testing.T) {
	before := runtime.NumGoroutine()
	stop := make(chan struct{}, 1)
	go func() {
		time.Sleep(200 * time.Millisecond)
		stop <- struct{}{}
	}()
	start := time.Now()
	_, unfinished := Run(Jobs{
		Count:    3,
		Parallel: 1,
		Limit:    3 * time.Second,
		Stop:     stop,
		Needed:   func(int) bool { return true },
		Work: func(ctx context.Context, i int, out *Output) int {
			<-ctx.Done()
			return 0
		},
	})
	if unfinished != 3 || time.Since(start) > 2*time.Second {
		t.Errorf("unfinished %d after %v", unfinished, time.Since(start))
	}
	noLeaks(t, before)
}
