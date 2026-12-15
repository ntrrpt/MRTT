package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestKeptAnswersSurviveClientChurn(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, b := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")
	dst := netip.MustParseAddr("203.0.113.7")
	profile := nodeRoutingProfile{ID: "p1", Rules: []nodeRoute{{Domains: []string{"example.com"}}}}
	set := routeSet("p1", 0)
	domains := map[string]string{set: "example.com"}
	answers := map[routingDNSAnswer]time.Time{
		{a, dst, set}: now.Add(90 * time.Second),
		{b, dst, set}: now.Add(500 * time.Millisecond), // about to expire
	}
	// Another client joined: same profile and domains, new script.
	kept, elements := keptAnswers(answers, domains, domains, map[netip.Addr]nodeRoutingProfile{a: profile, b: profile}, now)
	if len(kept) != 1 || !strings.Contains(elements, "10.77.0.2 . 203.0.113.7 timeout 90s") {
		t.Fatalf("kept %v, elements %q", kept, elements)
	}
	// The rule's domains changed: learned addresses no longer apply.
	if kept, _ := keptAnswers(answers, domains, map[string]string{set: "other.org"},
		map[netip.Addr]nodeRoutingProfile{a: profile}, now); len(kept) != 0 {
		t.Fatalf("kept answers of a changed rule: %v", kept)
	}
	// The client left or moved to another profile.
	other := nodeRoutingProfile{ID: "p2", Rules: profile.Rules}
	if kept, _ := keptAnswers(answers, domains, domains, map[netip.Addr]nodeRoutingProfile{a: other}, now); len(kept) != 0 {
		t.Fatalf("kept answers of a client in another profile: %v", kept)
	}
}
