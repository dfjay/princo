package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// normalizeAliases folds earlier v1 spellings into the same schema before
// merging. An overlay can change one field without replacing the entire block.
func normalizeAliases(root *yaml.Node) (bool, error) {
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
			changed = true
			group, name := "protocols", key
			if key == "egress" {
				group, name = "exits", "default"
			}
			dest := child(n, group)
			if dest != nil && (dest.Kind != yaml.MappingNode || child(dest, name) != nil) {
				return fmt.Errorf("%s: use %s.%s instead of setting both it and %s", where, group, name, key)
			}
			// Empty legacy egress meant inherit, unlike an empty exits.default.
			omit := key == "egress" && v.Kind == yaml.ScalarNode && (v.Value == "" || isNull(v))
			for i, c := range n.Content {
				if c != k {
					continue
				}
				if dest == nil && !omit {
					dest = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
					n.Content[i], n.Content[i+1] = yamlString(group), dest
				} else {
					n.Content = append(n.Content[:i], n.Content[i+2:]...)
				}
				break
			}
			if omit {
				continue
			}
			k.Value = name
			dest.Content = append(dest.Content, k, v)
		}
		for _, x := range values(child(n, "exits")) {
			if k, _ := lookupKey(x, "egress"); k != nil {
				if child(x, "via") != nil {
					return fmt.Errorf("%s.exits: use via instead of setting both via and egress", where)
				}
				changed = true
				k.Value = "via"
			}
		}
		if k, links := lookupKey(n, "frp"); k != nil {
			if child(n, "tunnels") != nil {
				return fmt.Errorf("%s: use tunnels instead of setting both tunnels and frp", where)
			}
			changed = true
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
