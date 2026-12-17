package fleet

import (
	"hash/fnv"
	"net/netip"
	"slices"

	"github.com/dfjay/princo/internal/secrets"
)

// Tunnel carries the existing Reality connection to Upstream. The transport
// connection runs the other way: Upstream dials Entry on ListenPort.
type Tunnel struct {
	Entry, Upstream       *Node
	ListenPort, LocalPort int
	Token                 string
	RelayUsers            []string
}

// Scope separates the independent credentials of a directed link.
func (t *Tunnel) Scope(purpose string) string {
	return "princo/tunnel/" + purpose + "/" + t.Entry.Name + "/" + t.Upstream.Name
}

// RelayAccount authenticates the outer hop before either engine writes a
// client's inner stream to a tunnel. Its only destination is the upstream's
// own Reality listener, never an arbitrary address supplied by the client.
func (t *Tunnel) RelayAccount() Account {
	id := t.Token
	if len(secrets.Placeholders([]byte(id))) == 0 {
		id = derivedUUID(id, t.Scope("relay"))
	}
	return Account{Name: "relay:" + t.Entry.Name, UUID: id}
}

func (n *Node) RealityPort() int {
	if n.Mux() {
		return MuxRealityPort
	}
	return 443
}

// RelayIP is a TEST-NET-1 destination inside a client detour only. The
// port identifies the link. Unlike a DNS name, the address can be excluded
// from Xray sniffing, which otherwise routes by the inner Reality SNI.
const RelayIP = "192.0.2.1"

func (n *Node) TunnelTo(up *Node) *Tunnel {
	for _, t := range n.Tunnels {
		if t.Upstream == up {
			return t
		}
	}
	return nil
}

// HopAddress changes only the socket destination, never the Reality identity.
func (n *Node) HopAddress(up *Node) (string, int) {
	if t := n.TunnelTo(up); t != nil {
		return "127.0.0.1", t.LocalPort
	}
	return up.Address, 443
}

const (
	firstTunnelPort = 10000
	lastTunnelPort  = 29999
)

// A link's identity, not its position in the file, determines its port.
// Never probe for the next free port: that could renumber an existing link.
func tunnelPort(entry, upstream string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(entry + "/" + upstream))
	return firstTunnelPort + int(h.Sum32()%(lastTunnelPort-firstTunnelPort+1))
}

// Reserve all built-in listeners even if currently disabled: enabling
// monitoring or an HTTPS site must not break an existing tunnel.
func (n *Node) reservedTCPPorts() map[int]string {
	ports := map[int]string{
		SitePort: "HTTPS site", MuxRealityPort: "Reality", MuxNaivePort: "Naive",
		APIPort: "engine API", MonitorPort: "monitor proxy",
	}
	if r := n.Reality; r != nil && localHost(r.TargetHost) {
		ports[r.TargetPort] = "protocols.reality.target"
	}
	for _, p := range n.Passthrough {
		if host, port, ok := hostPort(p.Target); ok && localHost(host) {
			ports[port] = "passthrough." + p.Host
		}
	}
	return ports
}

func (b *builder) tunnels() {
	for _, n := range b.f.Nodes {
		cfg, _ := b.cfg.Nodes.Get(n.Name)
		if cfg.Tunnels.Len() == 0 {
			continue
		}
		if _, err := netip.ParseAddr(n.Address); err != nil && !hostnameRe.MatchString(n.Address) {
			b.errorf("nodes.%s.tunnels: address must be a hostname or IP address", n.Name)
		}
		used := n.reservedTCPPorts()
		for _, name := range slices.Sorted(slices.Values(cfg.Tunnels.Keys())) {
			c, _ := cfg.Tunnels.Get(name)
			where := "nodes." + n.Name + ".tunnels." + name
			before := len(b.errs)
			if c.Type != "frp" {
				b.errorf("%s.type: want frp, got %q", where, c.Type)
			}
			local := tunnelPort(n.Name, name)
			if c.LocalPort != nil {
				local = *c.LocalPort
			}
			check := func(field string, port int) {
				if port < 1024 || port > 65535 {
					b.errorf("%s.%s: want 1024..65535, got %d", where, field, port)
				} else if other, ok := used[port]; ok {
					b.errorf("%s.%s: port %d already used by %s; choose a different port", where, field, port, other)
				} else {
					used[port] = where + "." + field
				}
			}
			check("listen_port", c.ListenPort)
			check("local_port", local)
			up, ok := b.f.Node(name)
			switch {
			case !ok:
				b.errorf("%s: unknown node", where)
			case up == n:
				b.errorf("%s: cannot tunnel to itself", where)
			case up.Reality == nil:
				b.errorf("%s: upstream needs reality", where)
			case len(up.Dials(n.Engine)) == 0:
				b.errorf("%s: %s cannot dial upstream Reality over %s", where, n.Engine, kinds(up.Reality.Transports))
			}
			// A bad port is independent of the link credential. Never build
			// secret paths from invalid or unresolved endpoint names.
			var token string
			if ok && up != n && ValidName(n.Name) && ValidName(name) && c.Type == "frp" {
				token = b.filled(where, nil, "nodes/"+n.Name+"/frp/"+name, SecretPassword)
			}
			if len(b.errs) != before {
				continue
			}
			t := &Tunnel{Entry: n, Upstream: up, ListenPort: c.ListenPort, LocalPort: local, Token: token}
			n.Tunnels = append(n.Tunnels, t)
			up.IncomingTunnels = append(up.IncomingTunnels, t)
			t.RelayUsers = b.f.relayUsers(n, up)
			if len(t.RelayUsers) == 0 && !slices.Contains(n.Upstreams(), up) {
				b.errorf("%s: no chain, eligible relay user or monitor route uses this hop", where)
			}
		}
	}
}

// Relay permissions are the intersection of both nodes' user lists, never
// a client group's presentation. The exit still authenticates the inner hop.
func (f *Fleet) relayUsers(n, up *Node) []string {
	if _, ok := n.Dial(ClientEngine); !ok {
		return nil
	}
	if _, ok := up.Dial(ClientEngine); !ok {
		return nil
	}
	var names []string
	for _, u := range f.UsersOf(n) {
		if slices.Contains(u.Nodes, up) {
			names = append(names, u.Name)
		}
	}
	return names
}
