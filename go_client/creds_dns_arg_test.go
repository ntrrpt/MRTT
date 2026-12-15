package main

import (
	"reflect"
	"testing"
)

func TestGoDNSServersForArgCustomIPv6(t *testing.T) {
	got := goDNSServersForArg("custom:2001:4860:4860::8888, [2606:4700::1111], 9.9.9.9, 1.1.1.1:5353, [2001:db8::1]:853")
	want := []string{"[2001:4860:4860::8888]:53", "[2606:4700::1111]:53", "9.9.9.9:53", "1.1.1.1:5353", "[2001:db8::1]:853"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
