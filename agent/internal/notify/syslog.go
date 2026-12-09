package notify

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/decision"
	"github.com/Wicknaer/ai-unauthorized-change-detector/agent/internal/logger"
)

// Syslog forwarding (FR-15, SR-06). Every record is copied to a remote syslog receiver, so an
// attacker who later edits or deletes the local alert log cannot remove the copy. The address
// comes from the environment like the webhook URL.
const (
	EnvSyslogAddr = "FIM_SYSLOG_ADDR" // tcp://host:port or udp://host:port
	EnvSyslogMin  = "FIM_SYSLOG_MIN"  // minimum severity to forward, default INFO (a full copy)
)

// facility local0 (16); RFC 5424 severities.
func syslogPRI(s decision.Severity) int {
	sev := 6 // informational
	switch s {
	case decision.Critical:
		sev = 2
	case decision.High:
		sev = 3
	case decision.Medium:
		sev = 4
	}
	return 16*8 + sev
}

// FormatSyslog renders a record as an RFC 5424 message whose MSG part is the JSON record,
// so the receiver can store the original hash-chained line.
func FormatSyslog(host string, pid int, r logger.Record) (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("<%d>1 %s %s fimagent %d %s - %s", syslogPRI(r.Severity),
		r.Time.UTC().Format(time.RFC3339Nano), host, pid, r.Type, b), nil
}

// ParseSyslog returns the JSON record carried by a message written by FormatSyslog.
func ParseSyslog(line string) (string, bool) {
	i := strings.Index(line, " - {")
	if !strings.HasPrefix(line, "<") || i < 0 {
		return "", false
	}
	return line[i+3:], true
}

// Syslog sends records in the background over TCP (newline framed, RFC 6587) or UDP. A slow
// or unreachable receiver never delays detection: when the queue is full, records are dropped
// and counted.
type Syslog struct {
	network, addr string
	min           decision.Severity
	host          string
	q             chan logger.Record
	wg            sync.WaitGroup
	conn          net.Conn
	sent          atomic.Int64
	failed        atomic.Int64
	dropped       atomic.Int64
}

// NewSyslog parses an address like tcp://collector:5140.
func NewSyslog(address string, min decision.Severity) (*Syslog, error) {
	network, addr, ok := strings.Cut(address, "://")
	if !ok {
		network, addr = "udp", address
	}
	if network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("syslog address %q: use tcp://host:port or udp://host:port", address)
	}
	if min == "" {
		min = decision.Info
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "-"
	}
	s := &Syslog{network: network, addr: addr, min: min, host: host, q: make(chan logger.Record, 1024)}
	s.wg.Add(1)
	go s.loop()
	return s, nil
}

// Notify queues a record if it is severe enough. It never blocks.
func (s *Syslog) Notify(r logger.Record) {
	if r.Severity.Rank() < s.min.Rank() {
		return
	}
	select {
	case s.q <- r:
	default:
		s.dropped.Add(1)
	}
}

// Close sends what is queued (up to the timeout) and stops.
func (s *Syslog) Close(timeout time.Duration) {
	close(s.q)
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

// Stats returns sent, failed and dropped counts.
func (s *Syslog) Stats() (sent, failed, dropped int64) {
	return s.sent.Load(), s.failed.Load(), s.dropped.Load()
}

func (s *Syslog) loop() {
	defer s.wg.Done()
	defer func() {
		if s.conn != nil {
			s.conn.Close()
		}
	}()
	for r := range s.q {
		msg, err := FormatSyslog(s.host, os.Getpid(), r)
		if err == nil {
			err = s.send(msg)
		}
		if err != nil {
			s.failed.Add(1)
		} else {
			s.sent.Add(1)
		}
	}
}

// send writes one message, reconnecting once if the connection was lost.
func (s *Syslog) send(msg string) error {
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if s.conn == nil {
			if s.conn, err = net.DialTimeout(s.network, s.addr, 3*time.Second); err != nil {
				s.conn = nil
				return err
			}
		}
		s.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err = s.conn.Write([]byte(msg + "\n")); err == nil {
			return nil
		}
		s.conn.Close()
		s.conn = nil
	}
	return err
}

// Collect runs a small syslog receiver (tcp and udp on the same port) and appends the JSON
// record of every message to out, one per line. It stands in for a remote log server in the lab.
func Collect(listen, out string, stop <-chan struct{}) error {
	f, err := os.OpenFile(out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	var mu sync.Mutex
	store := func(line string) {
		rec, ok := ParseSyslog(strings.TrimRight(line, "\r\n"))
		if !ok {
			return
		}
		mu.Lock()
		f.WriteString(rec + "\n")
		mu.Unlock()
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		ln.Close()
		return err
	}
	go func() {
		<-stop
		ln.Close()
		pc.Close()
	}()
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			store(string(buf[:n]))
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-stop:
				return nil
			default:
				return err
			}
		}
		go func() {
			defer c.Close()
			sc := bufio.NewScanner(c)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			for sc.Scan() {
				store(sc.Text())
			}
		}()
	}
}
