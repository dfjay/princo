package fleet

import (
	"hash/fnv"
	"net/netip"
	"slices"

	"github.com/dfjay/princo/internal/secrets"
)

// Tunnel carries the existing Reality connection to Upstream. The transport
// connection runs the other way: Upstream dials Entry on BindPort.
type Tunnel struct {
	Entry, Upstream     *Node
	BindPort, ProxyPort int
	Token               string
	RelayUsers          []string
}

// RelayAccount authenticates the outer hop before either engine writes a
// client's inner stream to a tunnel. Its only destination is the upstream's
// own Reality listener, never an arbitrary address supplied by the client.
func (t *Tunnel) RelayAccount() Account {
	id := t.Token
	if len(secrets.Placeholders([]byte(id))) == 0 {
		id = derivedUUID(id, "princo/frp/relay/"+t.Entry.Name+"/"+t.Upstream.Name)
	}
	return Account{Name: "frp:" + t.Entry.Name, UUID: id}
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
	for _, t := range n.FRP {
		if t.Upstream == up {
			return t
		}
	}
	return nil
}

// HopAddress changes only the socket destination, never the Reality identity.
func (n *Node) HopAddress(up *Node) (string, int) {
	if t := n.TunnelTo(up); t != nil {
		return "127.0.0.1", t.ProxyPort
	}
	return up.Address, 443
}

// A link's identity, not its position in the file, determines its port.
// Never probe for the next free port: that could renumber an existing link.
func tunnelPort(entry, upstream string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(entry + "/" + upstream))
	return 10000 + int(h.Sum32()%20000)
}

func (b *builder) frp() {
	for _, n := range b.f.Nodes {
		cfg, _ := b.cfg.Nodes.Get(n.Name)
		if cfg.Tunnels.Len() == 0 {
			continue
		}
		if _, err := netip.ParseAddr(n.Address); err != nil && !hostnameRe.MatchString(n.Address) {
			b.errorf("nodes.%s.tunnels: address must be a hostname or IP address", n.Name)
		}
		used := map[int]string{}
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
				if port < 1024 || port > 65535 || port >= 8443 && port <= MonitorPort {
					b.errorf("%s.%s: want 1024..65535 outside 8443..8447, got %d", where, field, port)
				} else if other, ok := used[port]; ok {
					b.errorf("%s.%s: port %d already used by %s; choose distinct listen_port and local_port values", where, field, port, other)
				}
				used[port] = where + "." + field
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
			}
			if len(b.errs) != before {
				continue
			}
			token := b.filled(where, nil, "nodes/"+n.Name+"/frp/"+name, SecretPassword)
			t := &Tunnel{Entry: n, Upstream: up, BindPort: c.ListenPort, ProxyPort: local, Token: token}
			n.FRP = append(n.FRP, t)
			up.FRPClients = append(up.FRPClients, t)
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
