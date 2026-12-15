package main

import (
	"net"
	"testing"
	"time"
)

// deadlineConn rejects writes after an expired write deadline, as pion's
// udp.Conn does.
type deadlineConn struct {
	net.Conn
	deadline time.Time
	written  int
}

func (c *deadlineConn) SetWriteDeadline(t time.Time) error { c.deadline = t; return nil }

func (c *deadlineConn) Write(b []byte) (int, error) {
	if !c.deadline.IsZero() && !time.Now().Before(c.deadline) {
		return 0, &net.OpError{Op: "write", Err: errTimeout{}}
	}
	c.written += len(b)
	return len(b), nil
}

type errTimeout struct{}

func (errTimeout) Error() string   { return "i/o timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

// The downlink worker leaves its own expired deadline on the connection;
// the keepalive answer must still go out.
func TestKeepaliveAnswerSurvivesExpiredDownlinkDeadline(t *testing.T) {
	conn := &deadlineConn{deadline: time.Now().Add(-time.Second)}
	answerKeepalive(conn, 30)
	if conn.written != len(keepalivePong) {
		t.Fatalf("keepalive answer not written after an expired deadline")
	}
}
