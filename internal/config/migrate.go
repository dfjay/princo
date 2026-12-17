package config

import (
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Migrate prints one file, not a merged fleet. Relative secret locations
// must stay relative to the file that introduced them.
func Migrate(data []byte) ([]byte, error) {
	// Never silently drop a second YAML document on export.
	if _, err := parseRoot(data); err != nil {
		return nil, err
	}
	_, root, err := parse(data)
	if err != nil {
		return nil, err
	}
	explicitTags(root)
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// upgrade normalizes v1 spellings before merging files, so an overlay
// can use either spelling without shadowing a whole protocol or exit.
func upgrade(root *yaml.Node) (bool, error) {
	if root == nil {
		return false, nil
	}
	changed := false
	node := func(where string, n *yaml.Node) error {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		for _, key := range []string{"reality", "hysteria2", "naive", "egress"} {
			k, v := lookupKey(n, key)
			if k == nil {
				continue
			}
			group, name := "protocols", key
			if key == "egress" {
				group, name = "exits", "default"
			}
			dest := child(n, group)
			if dest != nil && (dest.Kind != yaml.MappingNode || child(dest, name) != nil) {
				return fmt.Errorf("%s: use %s.%s instead of setting both it and %s", where, group, name, key)
			}
			for i, c := range n.Content {
				if c != k {
					continue
				}
				if dest == nil {
					dest = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
					n.Content[i], n.Content[i+1] = yamlString(group), dest
				} else {
					n.Content = append(n.Content[:i], n.Content[i+2:]...)
				}
				break
			}
			k.Value = name
			dest.Content = append(dest.Content, k, v)
			changed = true
		}
		for _, x := range values(child(n, "exits")) {
			if k, _ := lookupKey(x, "egress"); k != nil {
				if child(x, "via") != nil {
					return fmt.Errorf("%s.exits: use via instead of setting both via and egress", where)
				}
				k.Value = "via"
				changed = true
			}
		}
		if k, links := lookupKey(n, "frp"); k != nil {
			if child(n, "tunnels") != nil {
				return fmt.Errorf("%s: use tunnels instead of setting both tunnels and frp", where)
			}
			k.Value = "tunnels"
			for _, t := range values(links) {
				if t.Kind != yaml.MappingNode {
					continue
				}
				t.Content = append([]*yaml.Node{yamlString("type"), yamlString("frp")}, t.Content...)
				if k, _ := lookupKey(t, "bind_port"); k != nil {
					k.Value = "listen_port"
				}
				if k, _ := lookupKey(t, "proxy_port"); k != nil {
					k.Value = "local_port"
				}
			}
			changed = true
		}
		return nil
	}
	if err := node("defaults", child(root, "defaults")); err != nil {
		return false, err
	}
	nodes := child(root, "nodes")
	for i, n := range values(nodes) {
		if err := node("nodes."+nodes.Content[i*2].Value, n); err != nil {
			return false, err
		}
	}
	return changed, nil
}

func explicitTags(root *yaml.Node) {
	// The scalar spelling without tag: has always meant a tag, never
	// the identically named node. Lists are always literal node names.
	selector := func(m *yaml.Node, key string) {
		s := child(m, key)
		if s == nil || s.Kind != yaml.ScalarNode || isNull(s) || s.Value == "" || s.Value == "all" || s.Value == "!" {
			return
		}
		name, negated := strings.CutPrefix(s.Value, "!")
		if strings.HasPrefix(name, "tag:") {
			return
		}
		s.Value = "tag:" + name
		if negated {
			s.Value = "!" + s.Value
		}
		s.Tag = "!!str"
	}
	client := func(c *yaml.Node) {
		for _, g := range values(child(c, "groups")) {
			selector(g, "nodes")
			selector(g, "relay")
		}
	}
	client(child(root, "client"))
	for _, u := range values(child(root, "users")) {
		client(child(u, "client"))
	}
	monitor := child(root, "monitor")
	for _, ch := range values(child(monitor, "notify")) {
		selector(ch, "via")
	}
	if reach := child(monitor, "reach"); reach != nil && reach.Kind == yaml.SequenceNode {
		for _, r := range reach.Content {
			selector(r, "from")
			selector(r, "to")
		}
	}
}

func yamlString(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
}

func child(m *yaml.Node, key string) *yaml.Node {
	if m == nil {
		return nil
	}
	_, v := lookupKey(m, key)
	return v
}

func values(m *yaml.Node) []*yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	out := make([]*yaml.Node, 0, len(m.Content)/2)
	for i := 1; i < len(m.Content); i += 2 {
		out = append(out, m.Content[i])
	}
	return out
}
