package agent

import (
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLowerThreadPriority(t *testing.T) {
	done := make(chan int, 1)
	go func() {
		runtime.LockOSThread() // the thread exits with this goroutine
		if err := lowerThreadPriority(7); err != nil {
			t.Error(err)
		}
		p, err := unix.Getpriority(unix.PRIO_PROCESS, unix.Gettid())
		if err != nil {
			t.Error(err)
		}
		done <- p
	}()
	p := <-done
	// The raw syscall returns 20 - nice; libc wrappers return nice itself.
	if p != 13 && p != 7 {
		t.Fatalf("thread priority %d, want nice 7", p)
	}
	// The calling goroutine's thread keeps its priority.
	if q, _ := unix.Getpriority(unix.PRIO_PROCESS, unix.Gettid()); q == p {
		t.Fatalf("priority leaked to another thread: %d", q)
	}
}
