package host

import (
	"crypto/ed25519"
	"crypto/sha256"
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
	Binary     string   `json:"binary"`
	Name       string   `json:"name"`
	Config     string   `json:"config"`
	Files      []string `json:"files"`
	ListenPort int      `json:"listen_port"`
	LocalPort  int      `json:"local_port"`
}

func frpServices(n *fleet.Node) iter.Seq2[FRPService, *fleet.Tunnel] {
	return func(yield func(FRPService, *fleet.Tunnel) bool) {
		for _, t := range slices.Concat(n.FRP, n.FRPClients) {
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
	s := FRPService{Binary: binary, Name: name, Config: name + ".json", ListenPort: t.BindPort, LocalPort: t.ProxyPort}
	s.Files = []string{s.Config, name + ".crt"}
	if binary == "frps" {
		s.Files = append(s.Files, name+".key")
	}
	return s
}

const frpServerName = "princo-frp.invalid"

func (s FRPService) render(files map[string][]byte, t *fleet.Tunnel) error {
	// FRP's default TLS does not authenticate the server. Pin a certificate
	// specific to the link, derived separately from the login token.
	material := t.Entry.Name + "\x00" + t.Upstream.Name + "\x00" + t.Token
	cert, key, err := frpCertificate(material)
	if err != nil {
		return err
	}
	token := fmt.Sprintf("%x", sha256.Sum256([]byte("frp-auth\x00"+material)))
	if len(secrets.Placeholders([]byte(t.Token))) > 0 {
		token = t.Token // plan and missing-secret detection
	}
	files[s.Name+".crt"] = cert
	cfg := map[string]any{
		"auth": map[string]any{"method": "token", "token": token, "additionalScopes": []string{"HeartBeats", "NewWorkConns"}},
		"log":  map[string]any{"level": "warn"},
	}
	if s.Binary == "frps" {
		files[s.Name+".key"] = key
		cfg["bindPort"] = t.BindPort
		cfg["proxyBindAddr"] = "127.0.0.1"
		cfg["allowPorts"] = []any{map[string]int{"single": t.ProxyPort}}
		cfg["transport"] = map[string]any{"tls": map[string]any{
			"force": true, "certFile": s.Name + ".crt", "keyFile": s.Name + ".key",
		}}
	} else {
		cfg["serverAddr"], cfg["serverPort"] = t.Entry.Address, t.BindPort
		cfg["loginFailExit"] = false
		cfg["transport"] = map[string]any{"tls": map[string]any{
			"enable": true, "trustedCaFile": s.Name + ".crt", "serverName": frpServerName,
		}}
		local := 443
		if t.Upstream.Mux() {
			local = fleet.MuxRealityPort
		}
		cfg["proxies"] = []any{map[string]any{
			"name": "reality", "type": "tcp", "localIP": "127.0.0.1", "localPort": local, "remotePort": t.ProxyPort,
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
func frpCertificate(material string) ([]byte, []byte, error) {
	seed := sha256.Sum256([]byte("frp-tls\x00" + material))
	key := ed25519.NewKeyFromSeed(seed[:])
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
