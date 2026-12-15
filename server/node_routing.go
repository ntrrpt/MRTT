package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	nodeRoutingTable = "mrtt_node_routes"
	nodeRoutingEntry = "entry"
	nodeRoutingBlock = "block"
)

type nodeRoute struct {
	Selectors []string `json:"selectors"`
	Networks  []string `json:"networks,omitempty"`
	Domains   []string `json:"domains,omitempty"`
	Exit      string   `json:"exit"`
}

type nodeRoutingProfile struct {
	ID    string      `json:"id"`
	Name  string      `json:"name"`
	Rules []nodeRoute `json:"rules"`
}

// GeoSite suffixes include whole zones such as *.ru and *.xn--p1ai.
var routingZonePattern = regexp.MustCompile(`^\*\.(?:[a-z]{2,63}|xn--[a-z0-9][a-z0-9-]{0,57}[a-z0-9])$`)

func (s exitSettings) validateRouting() error {
	ids := map[string]bool{}
	if len(s.RoutingProfiles) > 32 {
		return errors.New("too many routing profiles")
	}
	for _, profile := range s.RoutingProfiles {
		if !exitIDPattern.MatchString(profile.ID) || ids[profile.ID] || !validName(profile.Name) || len(profile.Rules) > 64 {
			return errors.New("invalid routing profile")
		}
		ids[profile.ID] = true
		for _, rule := range profile.Rules {
			if len(rule.Selectors) == 0 || len(rule.Selectors) > 64 ||
				len(rule.Networks)+len(rule.Domains) == 0 || len(rule.Networks)+len(rule.Domains) > 20000 ||
				(rule.Exit != exitDirect && rule.Exit != nodeRoutingEntry && rule.Exit != nodeRoutingBlock && s.table(rule.Exit) == 0) {
				return errors.New("invalid routing rule")
			}
			for _, network := range rule.Networks {
				if !validRoutingIP(network) {
					return fmt.Errorf("invalid routing address: %s", network)
				}
			}
			for _, domain := range rule.Domains {
				host := strings.TrimPrefix(domain, "*.")
				if len(host) > 253 || (!routingDomainPattern.MatchString(host) && !routingZonePattern.MatchString(domain)) {
					return fmt.Errorf("invalid routing domain: %s", domain)
				}
			}
		}
	}
	for _, id := range s.RoutingConfigs {
		if !ids[id] {
			return errors.New("unknown routing profile")
		}
	}
	return nil
}

func (s *exitSettings) resetRoutingExit(exit string) {
	for i := range s.RoutingProfiles {
		for j := range s.RoutingProfiles[i].Rules {
			rule := &s.RoutingProfiles[i].Rules[j]
			if rule.Exit == exit {
				rule.Exit = exitDirect
			}
		}
	}
}

func routeMark(table int) string {
	return fmt.Sprintf("0x%x", (0x5000+table)<<16)
}

func nftNodeRouting(body string) error {
	return nftNodeRoutingContext(context.Background(), body)
}

// nftDNSTimeout bounds the nft run a DNS reply waits for: the raw downlink
// reader is blocked meanwhile, for every client of the interface.
const nftDNSTimeout = 2 * time.Second

func nftNodeRoutingContext(ctx context.Context, body string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(body)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft routing: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type routingDNSQuery struct {
	client, resolver netip.Addr
	port, id         uint16
}

type routingDNSAnswer struct {
	client, address netip.Addr
	set             string
}

type nodeRoutingRuntime struct {
	// nftMu orders kernel writes: a DNS batch never lands in a table that
	// apply() rebuilt after the batch was prepared. Lock order: nftMu, then mu.
	nftMu    sync.Mutex
	mu       sync.Mutex
	watching atomic.Bool
	script   string
	profiles map[netip.Addr]nodeRoutingProfile
	pending  map[routingDNSQuery]time.Time
	answers  map[routingDNSAnswer]time.Time
	// domains: the domain list behind each dns_* set of the applied script.
	domains map[string]string
}

// routeSetDomains maps every domain set of the settings to its domain list.
func routeSetDomains(settings exitSettings) map[string]string {
	sets := make(map[string]string)
	for _, profile := range settings.RoutingProfiles {
		for index, rule := range profile.Rules {
			if len(rule.Domains) != 0 {
				sets[routeSet(profile.ID, index)] = strings.Join(rule.Domains, "\x00")
			}
		}
	}
	return sets
}

func profileHasSet(profile nodeRoutingProfile, set string) bool {
	for index := range profile.Rules {
		if routeSet(profile.ID, index) == set {
			return true
		}
	}
	return false
}

// keptAnswers returns the learned DNS answers that stay valid under the new
// script: the client still uses the profile of the set and the set's domains
// are unchanged. The script lists client addresses, so it is rebuilt (delete
// table + add table) whenever any client connects or leaves; without this
// every client lost its domain routes until it asked DNS again.
func keptAnswers(answers map[routingDNSAnswer]time.Time, oldDomains, newDomains map[string]string,
	profiles map[netip.Addr]nodeRoutingProfile, now time.Time) (map[routingDNSAnswer]time.Time, string) {
	kept := make(map[routingDNSAnswer]time.Time)
	var elements strings.Builder
	for answer, until := range answers {
		left := until.Sub(now)
		domains, ok := newDomains[answer.set]
		profile, known := profiles[answer.client]
		if left < time.Second || !ok || oldDomains[answer.set] != domains || !known || !profileHasSet(profile, answer.set) {
			continue
		}
		kept[answer] = until
		fmt.Fprintf(&elements, "add element ip %s %s { %s . %s timeout %ds }\n",
			nodeRoutingTable, answer.set, answer.client, answer.address, int(left/time.Second))
	}
	return kept, elements.String()
}

var nodeRoutes nodeRoutingRuntime

func routeSet(profile string, index int) string {
	return fmt.Sprintf("dns_%s_%d", profile, index)
}

func buildNodeRoutes(settings exitSettings, sourceProfiles map[netip.Addr]string) (string, map[netip.Addr]nodeRoutingProfile, []int) {
	var body strings.Builder
	fmt.Fprintf(&body, "add table ip %[1]s\ndelete table ip %[1]s\nadd table ip %[1]s\n", nodeRoutingTable)
	fmt.Fprintf(&body, "add chain ip %s prerouting { type filter hook prerouting priority -160; policy accept; }\n", nodeRoutingTable)
	domainProfiles := make(map[netip.Addr]nodeRoutingProfile)
	tables := []int{}
	for _, profile := range settings.RoutingProfiles {
		var sources []string
		domainRules := slices.ContainsFunc(profile.Rules, func(rule nodeRoute) bool { return len(rule.Domains) != 0 })
		for source, id := range sourceProfiles {
			if id == profile.ID {
				sources = append(sources, source.String())
				if domainRules {
					domainProfiles[source] = profile
				}
			}
		}
		if len(sources) == 0 || len(profile.Rules) == 0 {
			continue
		}
		slices.Sort(sources)
		chain := "p_" + profile.ID
		fmt.Fprintf(&body, "add chain ip %s %s\n", nodeRoutingTable, chain)
		fmt.Fprintf(&body, "add rule ip %s prerouting iifname %q ip saddr { %s } jump %s\n",
			nodeRoutingTable, rawIfaceName, strings.Join(sources, ", "), chain)
		for index, rule := range profile.Rules {
			table := settings.table(rule.Exit)
			if rule.Exit == nodeRoutingEntry {
				table = 254
			}
			action := "return"
			if rule.Exit == nodeRoutingBlock {
				action = "drop"
			}
			if table != 0 {
				action = "meta mark set " + routeMark(table)
				if table != 254 {
					action += " ct mark set meta mark"
				}
				action += " return"
				if !slices.Contains(tables, table) {
					tables = append(tables, table)
				}
			}
			if len(rule.Networks) != 0 {
				set := fmt.Sprintf("ip_%s_%d", profile.ID, index)
				fmt.Fprintf(&body, "add set ip %s %s { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\n",
					nodeRoutingTable, set, strings.Join(rule.Networks, ", "))
				fmt.Fprintf(&body, "add rule ip %s %s ip daddr @%s %s\n",
					nodeRoutingTable, chain, set, action)
			}
			if len(rule.Domains) != 0 {
				fmt.Fprintf(&body, "# Domains %x\n", sha256.Sum256([]byte(strings.Join(rule.Domains, "\x00"))))
				set := routeSet(profile.ID, index)
				fmt.Fprintf(&body, "add set ip %s %s { type ipv4_addr . ipv4_addr; flags timeout; size 16384; }\n",
					nodeRoutingTable, set)
				fmt.Fprintf(&body, "add rule ip %s %s ip saddr . ip daddr @%s %s\n",
					nodeRoutingTable, chain, set, action)
			}
		}
	}
	// The RPDB sees the same policy for source validation on the reply.
	for _, exit := range settings.Exits {
		if slices.Contains(tables, exit.Table) {
			fmt.Fprintf(&body, "add rule ip %s prerouting iifname %q ct direction reply ct mark & 0xffff0000 == %s meta mark set ct mark\n",
				nodeRoutingTable, "mrtx"+exit.ID, routeMark(exit.Table))
		}
	}
	return body.String(), domainProfiles, tables
}

func enableCascadeReturnMark(id string) error {
	path := "/proc/sys/net/ipv4/conf/mrtx" + id + "/src_valid_mark"
	value, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(value)) == "1" {
		return nil
	}
	return os.WriteFile(path, []byte("1\n"), 0)
}

func ensureRoutingTableMarks(tables []int) error {
	if len(tables) == 0 {
		return nil
	}
	for _, policy := range []struct {
		priority string
		guard    bool
	}{{"10598", false}, {"10599", true}} {
		out, err := runCmd("ip", "-4", "-N", "rule", "show", "pref", policy.priority)
		if err != nil {
			return err
		}
		for _, table := range tables {
			mark := routeMark(table) + "/0xffff0000"
			if strings.Contains(out, "fwmark "+mark+" ") {
				continue
			}
			action := []string{"lookup", fmt.Sprint(table)}
			if policy.guard {
				action = []string{"unreachable"}
			}
			args := append([]string{"-4", "rule", "add", "pref", policy.priority, "iif", rawIfaceName,
				"fwmark", mark, "protocol", exitRuleProtocol}, action...)
			if result, err := runCmd("ip", args...); err != nil {
				return fmt.Errorf("ip rule for %s: %w: %s", mark, err, result)
			}
		}
	}
	return nil
}

func (r *nodeRoutingRuntime) apply(settings exitSettings, sources map[netip.Addr]string) error {
	script, profiles, tables := buildNodeRoutes(settings, sources)
	r.nftMu.Lock()
	defer r.nftMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, exit := range settings.Exits {
		if slices.Contains(tables, exit.Table) {
			if err := enableCascadeReturnMark(exit.ID); err != nil {
				return err
			}
		}
	}
	if r.script == script {
		r.profiles = profiles
		return nil
	}
	if len(sources) == 0 && r.script == "" {
		if _, err := runCmd("nft", "list", "table", "ip", nodeRoutingTable); err != nil {
			return nil
		}
	}
	if err := ensureRoutingTableMarks(tables); err != nil {
		return err
	}
	domains := routeSetDomains(settings)
	kept, elements := keptAnswers(r.answers, r.domains, domains, profiles, time.Now())
	// One nft transaction: the table is never seen without its learned routes.
	if err := nftNodeRouting(script + elements); err != nil {
		return err
	}
	r.script = script
	r.domains = domains
	r.profiles = profiles
	r.pending = make(map[routingDNSQuery]time.Time)
	r.answers = kept
	r.watching.Store(len(profiles) != 0)
	return nil
}

func routingDNSPacket(packet []byte, reply bool) (routingDNSQuery, []byte, bool) {
	offset := int(packet[0]&15) * 4
	if offset < 20 || len(packet) < offset+20 || packet[9] != 17 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return routingDNSQuery{}, nil, false
	}
	udp := packet[offset:]
	size := int(binary.BigEndian.Uint16(udp[4:6]))
	if size < 20 || size > len(udp) {
		return routingDNSQuery{}, nil, false
	}
	source := netip.AddrFrom4([4]byte(packet[12:16]))
	target := netip.AddrFrom4([4]byte(packet[16:20]))
	from, to := binary.BigEndian.Uint16(udp[:2]), binary.BigEndian.Uint16(udp[2:4])
	if reply {
		source, target, from, to = target, source, to, from
	}
	if to != 53 {
		return routingDNSQuery{}, nil, false
	}
	return routingDNSQuery{source, target, from, binary.BigEndian.Uint16(udp[8:10])}, udp[8:size], true
}

func matchesRoutingDomain(pattern, host string) bool {
	suffix, wildcard := strings.CutPrefix(pattern, "*.")
	return host == suffix || wildcard && strings.HasSuffix(host, "."+suffix)
}

func (r *nodeRoutingRuntime) observeDNS(packet []byte, reply bool) {
	if !r.watching.Load() || len(packet) < 20 {
		return
	}
	key, payload, ok := routingDNSPacket(packet, reply)
	if !ok {
		return
	}
	r.mu.Lock()
	locked := true
	defer func() {
		if locked {
			r.mu.Unlock()
		}
	}()
	profile, known := r.profiles[key.client]
	if !known {
		return
	}
	now := time.Now()
	if !reply {
		if len(r.pending) >= 2048 {
			for query, until := range r.pending {
				if !until.After(now) {
					delete(r.pending, query)
				}
			}
		}
		if len(r.pending) < 2048 {
			r.pending[key] = now.Add(12 * time.Second)
		}
		return
	}
	if !r.pending[key].After(now) {
		return
	}
	delete(r.pending, key)
	var message dnsmessage.Message
	if message.Unpack(payload) != nil || !message.Response || message.Truncated || message.RCode != dnsmessage.RCodeSuccess ||
		len(message.Questions) != 1 {
		return
	}
	host := strings.ToLower(strings.TrimSuffix(message.Questions[0].Name.String(), "."))
	// The reply reaches the client only after its addresses are in the set (the
	// caller waits for this call), so the first packets already take the rule's
	// route. All A records go to nft in one run, without holding r.mu: a CDN
	// reply with many records used to fork nft once per record under the lock.
	var batch strings.Builder
	added := make(map[routingDNSAnswer]time.Time)
	for index, rule := range profile.Rules {
		if !slices.ContainsFunc(rule.Domains, func(pattern string) bool { return matchesRoutingDomain(pattern, host) }) {
			continue
		}
		set := routeSet(profile.ID, index)
		for _, answer := range message.Answers {
			record, ok := answer.Body.(*dnsmessage.AResource)
			if !ok {
				continue
			}
			address := netip.AddrFrom4(record.A)
			if !rawPublicDestination(address) {
				continue
			}
			key := routingDNSAnswer{key.client, address, set}
			if r.answers[key].After(now) {
				continue
			}
			if len(r.answers) >= 16384 {
				for item, until := range r.answers {
					if !until.After(now) {
						delete(r.answers, item)
					}
				}
			}
			if len(r.answers)+len(added) >= 16384 {
				break
			}
			if _, dup := added[key]; dup {
				continue
			}
			ttl := min(max(answer.Header.TTL, 1), 1800)
			fmt.Fprintf(&batch, "add element ip %s %s { %s . %s timeout %ds }\n",
				nodeRoutingTable, set, key.client, key.address, ttl)
			added[key] = now.Add(time.Duration(ttl) * time.Second)
		}
		break // The first matching domain rule has priority over the rules below it.
	}
	if len(added) == 0 {
		return
	}
	script := r.script
	r.mu.Unlock()
	locked = false
	r.nftMu.Lock()
	defer r.nftMu.Unlock()
	r.mu.Lock()
	locked = true
	if r.script != script {
		return // apply() rebuilt the table meanwhile: the sets may differ now.
	}
	r.mu.Unlock()
	locked = false
	ctx, cancel := context.WithTimeout(context.Background(), nftDNSTimeout)
	err := nftNodeRoutingContext(ctx, batch.String())
	cancel()
	if err != nil {
		return
	}
	r.mu.Lock()
	locked = true
	for key, until := range added {
		r.answers[key] = until
	}
}
