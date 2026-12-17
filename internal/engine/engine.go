// Package engine defines the contract every supported VPN engine (sing-box,
// xray, ...) implements, plus a registry for looking them up by name.
package engine

import (
	"fmt"
	"sync"

	"github.com/dfjay/princo/internal/fleet"
)

// Where a rendered server config expects things on the host. Whatever
// deploys the node (the NixOS module, princo deploy) puts them there.
const (
	// RuleSetDir holds the geosite/geoip rule sets in the engine's format:
	// one <tag>.srs each for sing-box, geosite.dat and geoip.dat for xray.
	RuleSetDir = "/var/lib/princo/rules"
	// CertDir holds <certificate name>/{fullchain,key}.pem.
	CertDir      = "/var/lib/princo/certs"
	MuxNaivePort = fleet.MuxNaivePort
	// LoopbackInterface binds the engine's listeners behind the
	// multiplexer, on :: for both 127.0.0.1 and ::1.
	LoopbackInterface = "lo"
	APIPort           = fleet.APIPort
	MonitorPort       = fleet.MonitorPort
)

// WarpTag is the WARP outbound, or endpoint, of a server config, which the
// monitor names to the engine's API.
const WarpTag = "warp"

// EgressTag names the server outbound a route selects, independent of
// which (possibly several) accounts and exits use it.
func EgressTag(n *fleet.Node, e fleet.Egress) string {
	switch e.Kind {
	case fleet.EgressWarp:
		return WarpTag
	case fleet.EgressNode:
		t, _ := e.Node.Dial(n.Engine)
		return e.Chain.ID(e.Node, t.Protocol())
	case fleet.EgressProxy:
		return "proxy:" + e.Proxy.Name
	default:
		return "direct"
	}
}

// ServerRule scopes a node rule to login names. No names means everyone.
// For ActionVia, Via is the outbound tag, not a client group.
type ServerRule struct {
	fleet.Rule
	Users []string
}

// ServerRules applies the same precedence on both engines. Reject and sniff
// apply to everyone. Direct exceptions belong only to the default path;
// they must not divert traffic from an explicitly selected exit.
func ServerRules(n *fleet.Node, accounts map[string][]string) []ServerRule {
	defaults := accounts[""]
	var rules []ServerRule
	for _, r := range n.Rules {
		rule := ServerRule{Rule: r}
		if r.Action == fleet.ActionDirect && len(n.Exits) > 0 {
			if len(defaults) == 0 {
				continue
			}
			rule.Users = defaults
		}
		rules = append(rules, rule)
	}
	guard := func(e fleet.Egress, users []string) {
		if e.Proxy == nil {
			return
		}
		reject := func(kind fleet.MatchKind, value string) {
			rules = append(rules, ServerRule{Users: users, Action: fleet.ActionReject, Match: []fleet.Matcher{{Kind: kind, Value: value}}})
		}
		// sing-box already rejects private addresses before node rules.
		// Xray's freedom protects them, but its proxy outbounds don't.
		switch n.Engine {
		case fleet.SingBox:
			reject(fleet.MatchNetwork, "icmp")
		case fleet.Xray:
			reject(fleet.MatchIP, "private")
		}
		if !e.Proxy.UDP {
			reject(fleet.MatchNetwork, "udp")
		}
	}
	for _, x := range n.Exits {
		users := accounts[x.Name]
		if len(users) == 0 {
			continue // never emit an unconditional exit rule
		}
		guard(x.Egress, users)
		rules = append(rules, ServerRule{Users: users, Action: fleet.ActionVia, Via: EgressTag(n, x.Egress)})
	}
	// Only the primary route remains after the named exits.
	guard(n.Egress, nil)
	return rules
}

// RelayListener is a private outbound to the receiving node's own
// Reality listener. Node names cannot contain colons.
const RelayListener = "relay:in:listener"

type RelayRule struct {
	Users    []string
	Port     int
	Outbound string
	Reject   bool
}

type RelayHop struct {
	Upstream  *fleet.Node
	UUID, Tag string
}

type Relays struct {
	Rules    []RelayRule
	Hops     []RelayHop
	Listener bool
}

// RelayRoutes runs before ordinary destination rules on both engines.
// Only the marker TCP socket is allowed for each link account; deny
// everything else before another route could pick up its traffic.
func RelayRoutes(n *fleet.Node) Relays {
	var p Relays
	for _, t := range n.IncomingTunnels {
		if len(t.RelayUsers) == 0 {
			continue
		}
		users := []string{t.RelayAccount().Name}
		p.Listener = true
		p.Rules = append(p.Rules,
			RelayRule{Users: users, Port: t.LocalPort, Outbound: RelayListener},
			RelayRule{Users: users, Reject: true})
	}
	for _, t := range n.Tunnels {
		if len(t.RelayUsers) == 0 {
			continue
		}
		tag := "relay:" + t.Upstream.Name
		p.Rules = append(p.Rules, RelayRule{Users: t.RelayUsers, Port: t.LocalPort, Outbound: tag})
		p.Hops = append(p.Hops, RelayHop{Upstream: t.Upstream, UUID: t.RelayAccount().UUID, Tag: tag})
	}
	return p
}

// MonitorInbound is the SOCKS proxy of a server config that the monitor
// sends its reports through; its user names the node they leave by.
const MonitorInbound = "monitor-in"

// MonitorTag is the outbound those reports leave through up with; no
// node's name has a colon to make another outbound's tag of it.
func MonitorTag(up *fleet.Node) string { return "monitor:" + up.Name }

// MonitorAccounts names the nodes that send their reports through n, as
// they log in there.
func MonitorAccounts(f *fleet.Fleet, n *fleet.Node) []string {
	var out []string
	for _, m := range f.MonitorsInto(n) {
		out = append(out, fleet.MonitorAccount(m))
	}
	return out
}

// WarpPeerPublicKey is Cloudflare WARP's WireGuard peer key.
const WarpPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

// ClientEngine renders client profiles whatever engine the servers run.
const ClientEngine = fleet.ClientEngine

// Platform is what a client profile runs on.
type Platform string

const (
	// AnyPlatform is a profile for the apps, whatever they run on.
	AnyPlatform Platform = ""
	// Linux is a profile for sing-box or another engine running as a
	// Linux service, a router's included.
	Linux Platform = "linux"
)

// Engine renders the fleet into one engine's config format.
type Engine interface {
	Name() string
	// MinVersion is the oldest release of the engine its configs work on.
	MinVersion() string
	// RenderServer renders the config of the named node.
	RenderServer(f *fleet.Fleet, node string) ([]byte, error)
	// RenderClient renders the named user's profile for platform p, as the
	// subscription site serves it under domain; empty without the site.
	RenderClient(f *fleet.Fleet, user string, p Platform, domain string) ([]byte, error)
	// ClientPlatforms are the platforms besides AnyPlatform it renders
	// profiles for.
	ClientPlatforms() []Platform
	// RuleSets lists the files in RuleSetDir a rendered server config loads.
	RuleSets(config []byte) []string
	// ClientRuleSets lists the files a rendered client profile fetches.
	ClientRuleSets(profile []byte) []string
}

var (
	registryMu sync.RWMutex
	registry   = map[string]func() Engine{}
)

// Register adds a factory under the engine's name. Safe to call from init().
func Register(name string, factory func() Engine) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[name] = factory
}

// Lookup returns a fresh engine instance for the given name.
func Lookup(name string) (Engine, error) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	f, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf("unknown engine %q", name)
	}
	return f(), nil
}

func unregister(name string) {
	registryMu.Lock()
	defer registryMu.Unlock()
	delete(registry, name)
}
