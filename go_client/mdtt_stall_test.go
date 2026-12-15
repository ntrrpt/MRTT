package main

import "testing"

func TestMDTTStalled(t *testing.T) {
	for _, c := range []struct {
		failures int
		timeout  bool
		want     bool
	}{
		{1, false, false}, // one refused request: maybe the network blinked
		{2, false, true},
		{1, true, true}, // a 45 s timeout already means a dead DNS session
	} {
		if got := mdttStalled(c.failures, c.timeout); got != c.want {
			t.Errorf("mdttStalled(%d, %v) = %v, want %v", c.failures, c.timeout, got, c.want)
		}
	}
}
