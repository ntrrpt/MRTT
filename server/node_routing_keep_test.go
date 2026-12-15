package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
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

func TestRouteSetDomainsTrackRulesAbove(t *testing.T) {
	settings := func(first []string) exitSettings {
		return exitSettings{RoutingProfiles: []nodeRoutingProfile{{ID: "p1", Rules: []nodeRoute{
			{Domains: first}, {Networks: []string{"10.0.0.0/8"}}, {Domains: []string{"example.com"}},
		}}}}
	}
	before := routeSetDomains(settings([]string{"a.org"}))
	after := routeSetDomains(settings([]string{"a.org", "*.com"}))
	set := routeSet("p1", 2)
	if before[set] == after[set] {
		t.Fatal("a change in a rule above did not change the set signature")
	}
	if _, ok := before[routeSet("p1", 1)]; ok {
		t.Fatal("a rule without domains got a domain set")
	}
}

func TestKeptAnswersExpireWithTheKernelElement(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, dst := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("203.0.113.7")
	profile := nodeRoutingProfile{ID: "p1", Rules: []nodeRoute{{Domains: []string{"example.com"}}}}
	set := routeSet("p1", 0)
	domains := map[string]string{set: "example.com"}
	answers := map[routingDNSAnswer]time.Time{{a, dst, set}: now.Add(1900 * time.Millisecond)}
	kept, elements := keptAnswers(answers, domains, domains, map[netip.Addr]nodeRoutingProfile{a: profile}, now)
	if !strings.Contains(elements, "timeout 1s") || !kept[routingDNSAnswer{a, dst, set}].Equal(now.Add(time.Second)) {
		t.Fatalf("kept %v, elements %q", kept, elements)
	}
}

func routingTestDNSQuery(client, resolver netip.Addr, port, id uint16) []byte {
	packet := make([]byte, 20+8+12)
	packet[0] = 0x45
	packet[9] = 17
	c, r := client.As4(), resolver.As4()
	copy(packet[12:16], c[:])
	copy(packet[16:20], r[:])
	udp := packet[20:]
	udp[0], udp[1] = byte(port>>8), byte(port)
	udp[3] = 53
	udp[5] = byte(len(udp))
	udp[8], udp[9] = byte(id>>8), byte(id)
	return packet
}

// The first applied table must let DNS learning record a query: the pending
// map was left nil and the first query of a domain-rule client panicked.
func TestFirstAppliedTableAcceptsDNSQuery(t *testing.T) {
	var r nodeRoutingRuntime
	client, other := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")
	resolver := netip.MustParseAddr("1.1.1.1")
	profile := nodeRoutingProfile{ID: "p1", Rules: []nodeRoute{{Domains: []string{"example.com"}}}}
	profiles := map[netip.Addr]nodeRoutingProfile{client: profile, other: profile}
	r.commitApplied("table", nil, profiles, nil)
	if !r.watching.Load() {
		t.Fatal("DNS learning is off after the first table")
	}
	r.observeDNS(routingTestDNSQuery(client, resolver, 40000, 7), false)
	r.observeDNS(routingTestDNSQuery(other, resolver, 40001, 8), false)
	if len(r.pending) != 2 {
		t.Fatalf("pending = %d, want 2", len(r.pending))
	}
	// A rebuild keeps the query of a client that still has domain rules.
	r.commitApplied("table2", nil, map[netip.Addr]nodeRoutingProfile{client: profile}, nil)
	if _, ok := r.pending[routingDNSQuery{client, resolver, 40000, 7}]; !ok || len(r.pending) != 1 {
		t.Fatalf("pending after rebuild = %v", r.pending)
	}
	if r.answers == nil {
		t.Fatal("answers map is nil")
	}
}

func routingTestDNSReply(t *testing.T, client, resolver netip.Addr, port, id uint16, host string) []byte {
	t.Helper()
	name := dnsmessage.MustNewName(host + ".")
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}},
		}},
	}
	payload, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 28+len(payload))
	packet[0] = 0x45
	packet[9] = 17
	r, c := resolver.As4(), client.As4()
	copy(packet[12:16], r[:])
	copy(packet[16:20], c[:])
	udp := packet[20:]
	udp[1] = 53
	udp[2], udp[3] = byte(port>>8), byte(port)
	udp[4], udp[5] = byte(len(udp)>>8), byte(len(udp))
	copy(udp[8:], payload)
	return packet
}

// A reply for a rule's domain whose addresses cannot reach nft in time is not
// delivered (the client would connect past the rule); other replies are.
func TestDNSReplyHeldWhenRuleRouteCannotBeRecorded(t *testing.T) {
	var r nodeRoutingRuntime
	client, resolver := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("1.1.1.1")
	profile := nodeRoutingProfile{ID: "p1", Rules: []nodeRoute{{Domains: []string{"example.com"}}}}
	r.commitApplied("table", nil, map[netip.Addr]nodeRoutingProfile{client: profile}, nil)

	r.observeDNS(routingTestDNSQuery(client, resolver, 40000, 7), false)
	r.observeDNS(routingTestDNSQuery(client, resolver, 40001, 8), false)
	r.nftMu.Lock() // a table rebuild holds nft past the DNS deadline
	defer r.nftMu.Unlock()
	if r.observeDNS(routingTestDNSReply(t, client, resolver, 40001, 8, "other.org"), true) != true {
		t.Fatal("reply outside the rules was held")
	}
	if r.observeDNS(routingTestDNSReply(t, client, resolver, 40000, 7, "example.com"), true) != false {
		t.Fatal("reply for a rule's domain delivered without its route")
	}
}
