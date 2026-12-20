package host

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"iter"
	"math/big"
	"slices"
	"time"

	"github.com/dfjay/princo/internal/fleet"
	"github.com/dfjay/princo/internal/secrets"
)

// FRPService runs one link. Separate frps instances keep a compromised
// upstream from claiming another upstream's port or using its credentials.
type FRPService struct {
	Binary          string   `json:"binary"`
	Name            string   `json:"name"`
	Config          string   `json:"config"`
	Files           []string `json:"files"`
	ListenPort      int      `json:"listen_port"`
	LocalPort       int      `json:"local_port"`
	UpstreamAddress string   `json:"upstream_address,omitempty"`
}

func (s FRPService) Unit() string { return "princo-" + s.Name + ".service" }

func frpServices(n *fleet.Node) iter.Seq2[FRPService, *fleet.Tunnel] {
	return func(yield func(FRPService, *fleet.Tunnel) bool) {
		for _, t := range slices.Concat(n.Tunnels, n.IncomingTunnels) {
			if !yield(frpService(n, t), t) {
				return
			}
		}
	}
}

func frpService(n *fleet.Node, t *fleet.Tunnel) FRPService {
	binary, peer := "frpc", t.Entry
	if n == t.Entry {
		binary, peer = "frps", t.Upstream
	}
	name := binary + "-" + peer.Name
	s := FRPService{Binary: binary, Name: name, Config: name + ".json", ListenPort: t.ListenPort, LocalPort: t.LocalPort}
	s.Files = []string{s.Config, name + ".crt"}
	if n == t.Entry {
		s.UpstreamAddress = peer.Address
		s.Files = append(s.Files, name+".key")
	}
	return s
}

const frpServerName = "princo-frp.invalid"

func (s FRPService) render(files map[string][]byte, n *fleet.Node, t *fleet.Tunnel) error {
	// FRP's default TLS does not authenticate the server. Pin a certificate
	// specific to the link, derived separately from the login token.
	cert, key, err := frpCertificate(secrets.Derive(t.Token, t.Scope("frp-tls")))
	if err != nil {
		return err
	}
	token := fmt.Sprintf("%x", secrets.Derive(t.Token, t.Scope("frp-auth")))
	if len(secrets.Placeholders([]byte(t.Token))) > 0 {
		token = t.Token // plan and missing-secret detection
	}
	files[s.Name+".crt"] = cert
	cfg := map[string]any{
		"auth": map[string]any{"method": "token", "token": token, "additionalScopes": []string{"HeartBeats", "NewWorkConns"}},
		"log":  map[string]any{"level": "warn"},
	}
	if n == t.Entry {
		files[s.Name+".key"] = key
		cfg["bindPort"] = t.ListenPort
		cfg["proxyBindAddr"] = "127.0.0.1"
		cfg["allowPorts"] = []any{map[string]int{"single": t.LocalPort}}
		cfg["transport"] = map[string]any{"tls": map[string]any{
			"force": true, "certFile": s.Name + ".crt", "keyFile": s.Name + ".key",
		}}
	} else {
		cfg["serverAddr"], cfg["serverPort"] = t.Entry.Address, t.ListenPort
		cfg["loginFailExit"] = false
		cfg["transport"] = map[string]any{"tls": map[string]any{
			"enable": true, "trustedCaFile": s.Name + ".crt", "serverName": frpServerName,
		}}
		cfg["proxies"] = []any{map[string]any{
			"name": "reality", "type": "tcp", "localIP": "127.0.0.1", "localPort": t.Upstream.RealityPort(), "remotePort": t.LocalPort,
		}}
	}
	data, err := json.Marshal(cfg, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return err
	}
	files[s.Config] = append(data, '\n')
	return nil
}

// Both ends render the same pin without sharing an extra file or requiring
// ACME. Rotation is by link secret, not by wall clock or render order.
func frpCertificate(seed []byte) ([]byte, []byte, error) {
	key := ed25519.NewKeyFromSeed(seed)
	// The pin is a link identity, not a public CA certificate. Its fixed
	// validity window keeps both ends byte-identical across deployments.
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2120, 1, 1, 0, 0, 0, 0, time.UTC),
		DNSNames:     []string{frpServerName},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), nil
}
