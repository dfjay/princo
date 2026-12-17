package fleet

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"maps"
	"slices"
	"strings"
	"uuid"

	"github.com/dfjay/princo/internal/config"
	"github.com/dfjay/princo/internal/secrets"
)

const (
	ProxyHTTP   = "http"
	ProxyHTTPS  = "https"
	ProxySOCKS5 = "socks5"
)

type Proxy struct {
	Name, Type         string
	Host               string
	Port               int
	Username, Password string
	UDP                bool
}

// Exit offers another way out on the same listeners. Direct logins require
// node access; a chain uses its own account on the Reality listener.
type Exit struct {
	Name     string
	Egress   Egress
	accounts map[string]Account // keyed by the user, not the account name
	all      bool               // users: all also permits transit without a direct login
}

func (n *Node) exit(name string) *Exit {
	for i := range n.Exits {
		if n.Exits[i].Name == name {
			return &n.Exits[i]
		}
	}
	return nil
}

// Egresses lists each outbound once, primary first (xray's default).
func (n *Node) Egresses() []Egress {
	out := []Egress{n.Egress}
	for _, x := range n.Exits {
		if !slices.Contains(out, x.Egress) {
			out = append(out, x.Egress)
		}
	}
	return out
}

func (b *builder) proxies() map[string]*Proxy {
	out := map[string]*Proxy{}
	for name, c := range b.cfg.Proxies.All() {
		where := "proxies." + name
		b.checkName(where, name)
		host, port, ok := hostPort(c.Address)
		if !ok {
			b.errorf("%s.address: want host:port", where)
		}
		if !slices.Contains([]string{ProxyHTTP, ProxyHTTPS, ProxySOCKS5}, c.Type) {
			b.errorf("%s.type: want http, https or socks5", where)
		}
		if c.UDP && c.Type != ProxySOCKS5 {
			b.errorf("%s.udp: only socks5 can carry UDP", where)
		}
		p := &Proxy{Name: name, Type: c.Type, Host: host, Port: port, UDP: c.UDP}
		if c.Auth {
			base := "proxies/" + name + "/"
			p.Username = b.filled(where+".username", c.Username, base+"username", SecretExternal)
			p.Password = b.filled(where+".password", c.Password, base+"password", SecretExternal)
			if c.Type != ProxySOCKS5 && strings.Contains(p.Username, ":") {
				b.errorf("%s.username: HTTP Basic usernames can't contain a colon", where)
			}
			// The placeholder for a long secret path can exceed the wire
			// limit even when the value fits. Check values, not paths.
			tooLong := func(s string) bool { return len(s) > 255 && len(secrets.Placeholders([]byte(s))) == 0 }
			if c.Type == ProxySOCKS5 && (tooLong(p.Username) || tooLong(p.Password)) {
				b.errorf("%s: SOCKS5 username and password must each fit in 255 bytes", where)
			}
		} else if c.Username != nil || c.Password != nil {
			b.errorf("%s: username and password need auth: true", where)
		}
		out[name] = p
	}
	return out
}

// egress resolves defaults and named exits through the same lookup.
func (b *builder) egress() {
	proxies := b.proxies()
	primary := func(where string, exits config.Ordered[config.Exit], fallback string) string {
		x, ok := exits.Get("default")
		if !ok {
			return fallback
		}
		if x.Users.All || x.Users.Names != nil {
			b.errorf("%s.exits.default: the primary egress always allows all users of the node; omit users", where)
		}
		return x.Via
	}
	for name := range b.cfg.Defaults.Exits.All() {
		if name != "default" {
			b.errorf("defaults.exits.%s: only default can be inherited", name)
		}
	}
	def := primary("defaults", b.cfg.Defaults.Exits, "direct")
	if def == "" {
		b.errorf("defaults.exits.default: specify a destination")
	}
	for _, n := range b.f.Nodes {
		c, _ := b.cfg.Nodes.Get(n.Name)
		where := "nodes." + n.Name
		credentials := map[string]string{}
		resolve := func(field, target string) Egress {
			switch target {
			case "":
				b.errorf("%s: specify an egress", field)
				return Egress{}
			case "direct":
				return Egress{Kind: EgressDirect}
			case "warp":
				if n.Warp == nil {
					n.Warp = b.warp(n, deref(c.Warp))
				}
				return Egress{Kind: EgressWarp}
			}
			if name, ok := strings.CutPrefix(target, "proxy:"); ok {
				p := proxies[name]
				if p == nil {
					b.errorf("%s: unknown proxy %q", field, name)
				}
				return Egress{Kind: EgressProxy, Proxy: p}
			}
			return b.chain(n, field, target, credentials)
		}
		n.Egress = resolve(where+".exits.default", primary(where, c.Exits, def))
		for name, x := range c.Exits.All() {
			field := where + ".exits." + name
			b.checkName(field, name)
			if name == "default" {
				continue
			}
			n.Exits = append(n.Exits, Exit{Name: name, Egress: resolve(field+".via", x.Via), all: x.Users.All})
		}
	}
}

// A named hop gets its own generated UUID: using the primary UUID would
// leave the upstream unable to tell the two routes apart.
func (b *builder) chain(n *Node, field, target string, credentials map[string]string) Egress {
	name, exit, named := strings.Cut(target, ":")
	up := b.f.nodes[name]
	if up == nil {
		b.errorf("%s: %q is not warp, direct, proxy:<name> or a node with an optional :exit", field, target)
		return Egress{}
	}
	if named && exit != "default" {
		c, _ := b.cfg.Nodes.Get(name)
		if _, ok := c.Exits.Get(exit); !ok || !ValidName(exit) {
			b.errorf("%s: node %s has no exit %q", field, name, exit)
			return Egress{}
		}
	} else {
		exit = ""
	}
	a := Account{Name: "chain:" + n.Name, Exit: exit}
	if exit != "" {
		a.Name += ":" + exit
	}
	switch {
	case up == n:
		b.errorf("%s: a node can't chain to itself", field)
	case up.Reality == nil:
		b.errorf("%s: chain upstream %s needs reality", field, name)
	case len(up.Dials(n.Engine)) == 0 && engineTransports[n.Engine] != nil:
		b.errorf("%s: engine %s can't connect to chain upstream %s, which serves reality over %s alone", field, n.Engine, name, kinds(up.Reality.Transports))
	default:
		path := secretChainUUID(n.Name, name, exit)
		if _, ok := credentials[path]; !ok {
			credentials[path] = b.filled(field, nil, path, SecretUUID)
		}
		a.UUID = credentials[path]
	}
	// Keep even a refused hop for cycle detection.
	return Egress{Kind: EgressNode, Node: up, Chain: a}
}

// Walk from every entry point with its actual users. A chain authenticates
// the previous node, not the original user, so check explicit allowlists
// all the way through intermediate hops, including their primary routes.
func (b *builder) checkChains() {
	grants := map[Egress][]string{}
	check := func(field, identity string, e *Egress, users []string) {
		path := b.checkChain(field, e, users)
		if len(path) == 0 {
			return
		}
		// Keep distinct entry paths separate even if they converge on
		// one shared hop. User names are sorted and cannot contain commas.
		// Wire identities retain the original v1 spelling across YAML migration.
		grant := identity + ":" + strings.Join(users, ",")
		for _, hop := range path {
			grants[hop] = append(grants[hop], grant)
		}
	}
	for _, n := range b.f.Nodes {
		where := "nodes." + n.Name
		if len(n.Exits) > 0 {
			b.checkExitUUIDs(n)
		}
		if n.Egress.Node != nil {
			var users []string
			for _, u := range b.f.UsersOf(n) {
				users = append(users, u.Name)
			}
			check(where+".exits.default", where+".egress", &n.Egress, users)
		}
		for i := range n.Exits {
			x := &n.Exits[i]
			if x.Egress.Node != nil {
				field := where + ".exits." + x.Name
				check(field+".via", field+".egress", &x.Egress, slices.Sorted(maps.Keys(x.accounts)))
			}
		}
	}
	if len(b.errs) == 0 && len(grants) > 0 {
		b.bindChainGrants(grants)
	}
}

// Bind both ends of a shared hop to the same effective access policy.
// A stale sender cannot keep using its old login after a receiver updates.
// Only public names and the existing hop secret are needed on either host.
func (b *builder) bindChainGrants(grants map[Egress][]string) {
	receivers := map[*Node]bool{}
	bind := func(e *Egress) {
		paths := grants[*e]
		// Planning and partial secret directories need the original marker.
		if len(paths) == 0 || len(secrets.Placeholders([]byte(e.Chain.UUID))) != 0 {
			return
		}
		slices.Sort(paths)
		scope := "princo/chain/v1/" + e.Node.Name + "/" + e.Chain.Name + "/" + strings.Join(paths, "/")
		e.Chain.UUID = derivedUUID(e.Chain.UUID, scope)
		receivers[e.Node] = true
	}
	for _, n := range b.f.Nodes {
		bind(&n.Egress)
		for i := range n.Exits {
			bind(&n.Exits[i].Egress)
		}
	}
	// Check the actual wire identities as well as the original secrets.
	for _, n := range b.f.Nodes {
		if receivers[n] && len(n.Exits) > 0 {
			b.checkExitUUIDs(n)
		}
	}
}

// Compare only identities accepted on the same inbound. Reality uses a
// UUID, Hysteria2 the exact password. Naive also authenticates a username.
func (b *builder) checkExitUUIDs(n *Node) {
	check := func(protocol string, accounts []Account) {
		seen := map[string]Account{}
		for _, a := range accounts {
			if a.UUID == "" {
				continue // already reported missing
			}
			key := a.UUID
			if protocol != "hysteria2" {
				key = realityIdentity(key)
			}
			if prev, ok := seen[key]; ok && prev.Exit != a.Exit {
				b.errorf("nodes.%s.protocols.%s: accounts %s and %s on different exits share a UUID", n.Name, protocol, prev.Name, a.Name)
			}
			seen[key] = a
		}
	}
	if n.Reality != nil {
		for _, t := range n.Reality.Transports {
			check(t.Protocol(), b.f.Accounts(n, t))
		}
	}
	if n.Hysteria2 != nil {
		check("hysteria2", b.f.UserAccounts(n))
	}
}

// VLESS keys valid UUIDs by their bytes, but treats non-UUID names as
// case-sensitive. sing-box also accepts compact UUIDs in braces or URNs.
func realityIdentity(raw string) string {
	s := raw
	switch {
	case len(s) == 34 && s[0] == '{' && s[33] == '}':
		s = s[1:33]
	case len(s) == 41:
		s = strings.TrimPrefix(s, "urn:uuid:")
	}
	if id, err := uuid.Parse(s); err == nil {
		return id.String()
	}
	return raw
}

// Return the hops up to the last named exit. This includes intermediate
// primary hops that could otherwise forward a stale grant to a paid exit.
func (b *builder) checkChain(field string, e *Egress, users []string) []Egress {
	var path []Egress
	protected := 0
	// Returning to a node on another exit need not be a loop.
	seen := map[*Egress]bool{}
	for e.Node != nil {
		seen[e] = true
		path = append(path, *e)
		up := e.Node
		target := up.Name
		next := &up.Egress
		if name := e.Chain.Exit; name != "" {
			protected = len(path)
			target += ":" + name
			x := up.exit(name)
			next = &x.Egress
			if !x.all {
				for _, user := range users {
					if _, ok := x.accounts[user]; !ok {
						b.errorf("%s: user %s is not allowed on upstream exit %s", field, user, target)
					}
				}
			}
		}
		if seen[next] {
			b.errorf("%s: chain loops back to %s", field, target)
			return nil
		}
		e = next
	}
	return path[:protected]
}

func (b *builder) warp(n *Node, w config.Warp) *Warp {
	where := "nodes." + n.Name + ".warp"
	host, port, ok := hostPort(cmp.Or(w.Endpoint, DefaultWarpEndpoint))
	if !ok {
		b.errorf("%s.endpoint: want host:port, e.g. engage.cloudflareclient.com:4500", where)
	}
	if w.Reserved != nil && (len(w.Reserved) != 3 || slices.ContainsFunc(w.Reserved, func(v int) bool { return v < 0 || v > 255 })) {
		b.errorf("%s.reserved: want 3 bytes, e.g. [12, 34, 56]", where)
	}
	return &Warp{
		PrivateKey: b.secret(where+".private_key", w.PrivateKey, secretWarp(n.Name, "private_key"), SecretExternal),
		IPv4:       b.secret(where+".ipv4", w.IPv4, secretWarp(n.Name, "ipv4"), SecretExternal),
		IPv6:       b.secret(where+".ipv6", w.IPv6, secretWarp(n.Name, "ipv6"), SecretExternal),
		Reserved:   w.Reserved,
		Host:       host,
		Port:       port,
	}
}

func (b *builder) exitUsers() {
	for _, n := range b.f.Nodes {
		c, _ := b.cfg.Nodes.Get(n.Name)
		for i, x := range n.Exits {
			spec, _ := c.Exits.Get(x.Name)
			where := "nodes." + n.Name + ".exits." + x.Name + ".users"
			users := spec.Users.Names
			if spec.Users.All {
				for _, u := range b.f.UsersOf(n) {
					users = append(users, u.Name)
				}
			} else if len(users) == 0 {
				b.errorf("%s: specify all or a nonempty list of users", where)
			}
			accounts := make(map[string]Account, len(users))
			for _, name := range users {
				u, ok := b.f.users[name]
				_, duplicate := accounts[name]
				switch {
				case !ok:
					b.errorf("%s: unknown user %q", where, name)
				case !slices.Contains(u.Nodes, n):
					b.errorf("%s: %s has no access to this node", where, name)
				case duplicate:
					b.errorf("%s: duplicate user %q", where, name)
				case u.UUID == "":
					b.errorf("%s: %s needs a nonempty UUID", where, name)
				default:
					accounts[name] = x.account(u, n)
				}
			}
			n.Exits[i].accounts = accounts
		}
	}
}

// Derive a distinct UUIDv8 per node and exit so rotating the user's UUID
// revokes every variant, without storing a second set of secrets.
func (x Exit) account(u *User, n *Node) Account {
	// A dot can't occur in either name. Unlike a colon, it's legal in a
	// Naive HTTP Basic username.
	name := u.Name + "." + x.Name
	id := derivedUUID(u.UUID, "princo/exit/v1/"+n.Name+"/"+name)
	return Account{Name: name, UUID: id, Exit: x.Name}
}

func derivedUUID(secret, scope string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(scope))
	id := uuid.UUID(mac.Sum(nil))
	id[6] = id[6]&0x0f | 0x80
	id[8] = id[8]&0x3f | 0x80
	return id.String()
}

// RouteAccounts groups login names by exit for both routing and DNS.
// The empty key is the primary route. Monitor reports have their own rules.
func (f *Fleet) RouteAccounts(n *Node) map[string][]string {
	names := map[string][]string{}
	add := func(a Account) {
		names[a.Exit] = append(names[a.Exit], a.Name)
	}
	for _, a := range f.UserAccounts(n) {
		add(a)
	}
	for _, a := range f.chainsInto(n) {
		add(a)
	}
	return names
}

// Accounts is shared by server listeners, client profiles and share links.
func (u *User) Accounts(n *Node) []Account {
	out := []Account{{Name: u.Name, UUID: u.UUID}}
	for _, x := range n.Exits {
		if a, ok := x.accounts[u.Name]; ok {
			out = append(out, a)
		}
	}
	return out
}

// UserAccounts excludes chain and monitor identities (Reality only).
func (f *Fleet) UserAccounts(n *Node) []Account {
	var out []Account
	for _, u := range f.UsersOf(n) {
		out = append(out, u.Accounts(n)...)
	}
	return out
}

// SupportsIPv6 follows the validated chain. A transit node's uplink
// matters only if a direct exception can send traffic out there. Those
// exceptions apply to primary accounts, never to named exits.
func (a Account) SupportsIPv6(n *Node) bool {
	for {
		e := n.Egress
		if a.Exit != "" {
			e = n.exit(a.Exit).Egress
		} else if !n.IPv6 && slices.ContainsFunc(n.Rules, func(r Rule) bool { return r.Action == ActionDirect }) {
			return false
		}
		if e.Node == nil {
			return n.IPv6
		}
		n, a = e.Node, e.Chain
	}
}

func (a Account) Label(u *User, n *Node, protocol string) string {
	name := u.Client.Name(u, n, protocol)
	if a.Exit != "" {
		name += " · " + a.Exit
	}
	return name
}

func (a Account) ID(n *Node, protocol string) string {
	id := MemberID(n, protocol)
	if a.Exit != "" {
		id += ":" + a.Exit
	}
	return id
}

// Accounts orders the user's available accounts as requested by the group.
func (g Group) Accounts(u *User, n *Node) []Account {
	if !g.Members.Matches(n) {
		return nil
	}
	accounts := u.Accounts(n)
	if len(g.Exits) == 0 {
		return accounts[:1]
	}
	var out []Account
	for _, name := range g.Exits {
		for _, a := range accounts {
			if cmp.Or(a.Exit, "default") == name {
				out = append(out, a)
			}
		}
	}
	return out
}
