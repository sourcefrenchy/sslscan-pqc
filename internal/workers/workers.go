// Package workers runs jobs some at a time, and hands over what they wrote in the order of the jobs. It ports
// workers.c.
//
// C runs each job in a child process, as its scanner keeps its state in globals and may call exit() anywhere. Here
// each job is a goroutine with its own buffered STDOUT, STDERR, XML and JSON, and these are what C's child processes
// could do and what takes their place:
//
//   - A crash (a signal) is a panic, which is recovered: the job's Result.Problem is ProblemCrashed.
//   - exit() is runtime.Goexit, or a value outside 0 to ValueMax: "its process exited early".
//   - The time limit (C's alarm()) cancels the job's context, and the job counts as failed at once, so that its slot
//     goes to the next job: a goroutine can't be killed, so one that doesn't notice its context ends by itself later.
//     What it writes after that is not kept.
//   - C's signal handling becomes Jobs.Stop, which the caller closes on the first SIGINT, SIGTERM or SIGHUP.
//
// Every goroutine that a job starts must recover its own panics: only those of Work itself are caught.
package workers

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"time"
)

// Max is the most jobs that run at a time (WORKERS_MAX).
const Max = 64

// ValueMax is the largest value that Work may return (WORKER_VALUE_MAX).
const ValueMax = 3

// C's words for why a job did not finish.
const (
	// ProblemTooLong is what C says when a job reaches the time limit.
	ProblemTooLong = "it took too long"
	// ProblemCrashed is what C says when a job crashes by abort(), the counterpart of a panic.
	ProblemCrashed = "its process was killed by signal 6"
	problemExited  = "its process exited early"
)

// Stream is one of the outputs of a job.
type Stream int

// The streams of a job, in C's order.
const (
	Stdout Stream = iota
	Stderr
	XML
	JSON
	streams
)

// ErrReadBack is the error of Output.Copy when the output can't be read back. C's words for it, which the caller
// prints, are "ERROR: Could not read back the output of a process."
var ErrReadBack = errors.New("could not read back the output of a process")

// ErrClosed is what a job's writes return once its output was handed over or its time is up.
var ErrClosed = errors.New("the output of this job is closed")

// Jobs says what to run.
type Jobs struct {
	Count    int
	Parallel int           // How many at a time, from 1 to Max.
	Limit    time.Duration // How long a job may take before it counts as failed, or 0: a server can answer forever.
	// Stop ends the run when it is closed or a value is sent on it: the jobs that are running are cancelled, those that finished
	// before them are handed over, and the others are counted as unfinished. Nil means never.
	Stop <-chan struct{}
	// Needed reports whether this job needs to run. If not, only Done is called for it, with a nil result. Nil means
	// that every job is needed.
	Needed func(i int) bool
	// Work runs the job, writing to out. Only a return from it counts as success, with a value from 0 to ValueMax.
	Work func(ctx context.Context, i int, out *Output) int
	// Done is called once for each job, in order, on the goroutine of Run. The result and its output are only valid
	// until it returns.
	Done func(i int, r *Result)
}

// Result is how a job ended.
type Result struct {
	Problem string // "" if the job finished. Otherwise why it didn't, in C's words.
	Value   int    // What Work returned: 0 to ValueMax.
	Started time.Time
	Output  *Output
	Panic   any    // For ProblemCrashed: what the job panicked with, and where.
	Stack   []byte //
}

// Output is what one job wrote. Work writes to its four writers; Done reads it with Text and Copy.
type Output struct {
	Stdout, Stderr, XML, JSON io.Writer

	mu     sync.Mutex
	closed bool
	data   [streams][]byte
	// Once stored in the spool: where.
	file          *os.File
	start, length [streams]int64
}

type writer struct {
	o *Output
	s Stream
}

func (w writer) Write(p []byte) (int, error) {
	w.o.mu.Lock()
	defer w.o.mu.Unlock()
	if w.o.closed {
		return 0, ErrClosed
	}
	w.o.data[w.s] = append(w.o.data[w.s], p...)
	return len(p), nil
}

// newOutput makes the output of a job. If together, what goes to STDERR goes to STDOUT, to keep it in order.
func newOutput(together bool) *Output {
	o := &Output{}
	o.Stdout, o.Stderr, o.XML, o.JSON = writer{o, Stdout}, writer{o, Stderr}, writer{o, XML}, writer{o, JSON}
	if together {
		o.Stderr = o.Stdout
	}
	return o
}

// close ends the job's writes. After it, only the goroutine of Run uses the output.
func (o *Output) close() {
	o.mu.Lock()
	o.closed = true
	o.mu.Unlock()
}

// Text returns what the job wrote to a stream (worker_text), or false if it can't be read back or is larger than max.
// The bytes must not be changed.
func (o *Output) Text(s Stream, max int) ([]byte, bool) {
	if o.file == nil {
		d := o.data[s]
		if len(d) > max {
			return nil, false
		}
		return d[:len(d):len(d)], true
	}
	if o.length[s] > int64(max) {
		return nil, false
	}
	text := make([]byte, o.length[s])
	if _, err := o.file.ReadAt(text, o.start[s]); err != nil {
		return nil, false
	}
	return text, true
}

// Copy copies what the job wrote to a stream (worker_copy). It returns ErrReadBack if that can't be read back, or the
// error of w.
func (o *Output) Copy(s Stream, w io.Writer) error {
	if o.file == nil {
		_, err := w.Write(o.data[s])
		return err
	}
	buffer := make([]byte, 65536)
	at, left := o.start[s], o.length[s]
	for left > 0 {
		n, err := o.file.ReadAt(buffer[:min(left, int64(len(buffer)))], at)
		if n == 0 && err != nil {
			return ErrReadBack
		}
		if _, err := w.Write(buffer[:n]); err != nil {
			return err
		}
		at += int64(n)
		left -= int64(n)
	}
	return nil
}

// The output of finished jobs is kept in one temporary file until it is their turn, so that one slow job at the start
// needs no memory for the ones after it. Without such a file, it stays in memory.
type spool struct {
	file  *os.File
	name  string // If the file could not be removed while open, as on Windows.
	size  int64
	count int // Jobs in it.
}

// createSpool opens a temporary file and, where the system allows that, removes its name.
var createSpool = func() (*os.File, error) {
	return os.CreateTemp("", "sslscan.")
}

func openSpool() *spool {
	f, err := createSpool()
	if err != nil {
		return nil
	}
	sp := &spool{file: f}
	if os.Remove(f.Name()) != nil {
		sp.name = f.Name()
	}
	return sp
}

func (sp *spool) close() {
	sp.file.Close()
	if sp.name != "" {
		os.Remove(sp.name)
	}
}

// store moves an output into the spool. If it can't be written, it stays in memory.
func (sp *spool) store(o *Output) {
	at := sp.size
	var start, length [streams]int64
	for s := range streams {
		start[s], length[s] = at, int64(len(o.data[s]))
		if _, err := sp.file.WriteAt(o.data[s], at); err != nil {
			return
		}
		at += length[s]
	}
	o.file, o.start, o.length, o.data = sp.file, start, length, [streams][]byte{}
	sp.size = at
	sp.count++
}

// release notes that a stored output was handed over.
func (sp *spool) release() {
	if sp.count--; sp.count == 0 && sp.file.Truncate(0) == nil {
		sp.size = 0
	}
}

// sameOutput reports whether STDOUT and STDERR are the same file, whose output must then stay in order.
var sameOutput = isSameOutput

func isSameOutput() bool {
	a, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	b, err := os.Stderr.Stat()
	if err != nil {
		return false
	}
	consoles := runtime.GOOS == "windows" && isConsole(os.Stdout) && isConsole(os.Stderr)
	return sameFile(runtime.GOOS, a, b, consoles)
}

// sameFile reports whether a and b are the same file, as C compares st_dev and st_ino. On Windows only a regular file
// has a volume and file index: os.SameFile is true for any two pipes or character devices there, so a pipe is never
// the same as anything else, and two character devices are the same only when both are the console (as a shared tty
// in C), which consoles reports: NUL is a character device too, and is not the console.
func sameFile(goos string, a, b os.FileInfo, consoles bool) bool {
	if goos == "windows" && (!a.Mode().IsRegular() || !b.Mode().IsRegular()) {
		const char = os.ModeDevice | os.ModeCharDevice
		return a.Mode()&char == char && b.Mode()&char == char && consoles
	}
	return os.SameFile(a, b)
}

type state int

const (
	waiting state = iota
	running
	finished
)

type job struct {
	state   state
	result  Result
	cancel  context.CancelFunc
	timer   *time.Timer
	spooled bool
}

// event is the end of a job: it returned, crashed, or reached the time limit.
type event struct {
	job    int
	result Result
}

// Run runs the jobs until all are done, or Stop is closed (workers_run). It returns how many jobs that were handed
// over did not finish, and how many jobs that were needed were not handed over because of Stop.
func Run(jobs Jobs) (failed, unfinished int) {
	if jobs.Count <= 0 {
		return 0, 0
	}
	needed := jobs.Needed
	if needed == nil {
		needed = func(int) bool { return true }
	}
	parallel := min(max(jobs.Parallel, 1), Max)
	together := sameOutput()
	sp := openSpool()
	if sp != nil {
		defer sp.close()
	}
	quit := make(chan struct{}) // Lets the goroutines of jobs that are left over end.
	defer close(quit)
	events := make(chan event)
	list := make([]job, jobs.Count)
	cancelRunning := func() {
		for i := range list {
			if list[i].state == running {
				list[i].stopTimer()
				list[i].cancel()
				list[i].result.Output.close()
				list[i].state = waiting
			}
		}
	}
	defer cancelRunning() // If Done panics.
	active := 0

	start := func(i int) {
		j := &list[i]
		ctx, cancel := context.WithCancel(context.Background())
		out := newOutput(together)
		*j = job{state: running, cancel: cancel, result: Result{Started: time.Now(), Output: out}}
		send := func(e event) {
			select {
			case events <- e:
			case <-quit:
			}
		}
		if jobs.Limit > 0 {
			j.timer = time.AfterFunc(jobs.Limit, func() { send(event{i, Result{Problem: ProblemTooLong}}) })
		}
		active++
		go func() {
			e := event{job: i}
			returned := false
			defer func() {
				if r := recover(); r != nil {
					e.result = Result{Problem: ProblemCrashed, Panic: r, Stack: debug.Stack()}
				} else if !returned {
					e.result = Result{Problem: problemExited}
				}
				send(e)
			}()
			e.result.Value = jobs.Work(ctx, i, out)
			returned = true
			if e.result.Value < 0 || e.result.Value > ValueMax {
				e.result = Result{Problem: problemExited}
			}
		}()
	}

	next := 0
	finish := func(e event) {
		j := &list[e.job]
		if j.state != running { // It ended after its time was up.
			return
		}
		j.stopTimer()
		j.cancel()
		j.result.Output.close()
		j.state = finished
		active--
		j.result.Problem, j.result.Value, j.result.Panic, j.result.Stack = e.result.Problem, e.result.Value, e.result.Panic, e.result.Stack
		if e.job != next && sp != nil {
			sp.store(j.result.Output)
			j.spooled = j.result.Output.file != nil
		}
	}

	handOver := func(i int, need bool) {
		j := &list[i]
		if !need {
			if jobs.Done != nil {
				jobs.Done(i, nil)
			}
			return
		}
		if j.result.Problem != "" {
			failed++
		}
		if jobs.Done != nil {
			jobs.Done(i, &j.result)
		}
		if j.spooled {
			sp.release()
		}
		j.result = Result{} // Its output may be large.
	}

	stop := false // A value received on Stop is not received again.
	stopped := func() bool {
		if !stop {
			select {
			case <-jobs.Stop:
				stop = true
			default:
			}
		}
		return stop
	}

	upcoming := 0
	for next < jobs.Count {
		if stopped() {
			break
		}
		for active < parallel && upcoming < jobs.Count {
			if needed(upcoming) {
				start(upcoming)
			}
			upcoming++
		}
		need := needed(next)
		if !need || list[next].state == finished {
			handOver(next, need)
			next++
			continue
		}
		select {
		case e := <-events:
			finish(e)
		case <-jobs.Stop:
			stop = true
		}
	}
	if next == jobs.Count {
		return failed, 0
	}

	// Stopped: keep what finished in time, as C's reap() does before it kills the children.
	for drained := false; !drained; {
		select {
		case e := <-events:
			finish(e)
		default:
			drained = true
		}
	}
	cancelRunning()
	for ; next < jobs.Count; next++ {
		need := needed(next)
		if need && list[next].state == finished {
			handOver(next, need)
		} else if need {
			unfinished++
		}
	}
	return failed, unfinished
}

func (j *job) stopTimer() {
	if j.timer != nil {
		j.timer.Stop()
	}
}
