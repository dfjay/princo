package deploy

import (
	"fmt"
	"path"

	"github.com/dfjay/princo/internal/bundle"
	"github.com/dfjay/princo/internal/host"
)

var frp = engineSpec{
	version: "0.72.1",
	release: release{
		URL: "https://github.com/fatedier/frp/releases/download/v{version}/frp_{version}_linux_{arch}.tar.gz",
		SHA256: map[string]string{
			"amd64": "2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394",
			"arm64": "3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d",
		},
		Files: []string{"frps", "frpc"},
	},
}

func addFRP(b *bundle.Bundle, s host.FRPService, files map[string][]byte) error {
	bin := path.Join(frp.dir(), s.Binary)
	name := "princo-" + s.Name + ".service"
	unit := path.Join("/etc/systemd/system", name)
	data, err := execute("princo-frp.service", map[string]any{
		"Service": s, "Bin": bin, "Dir": FilesDir,
	})
	if err != nil {
		return err
	}
	u := bundle.Unit{Name: name, Files: []string{unit}, Check: []string{
		"/usr/bin/env", "-C", FilesDir, bin, "verify", "-c", s.Config,
	}}
	for _, file := range s.Files {
		if len(files[file]) == 0 {
			return fmt.Errorf("%s is missing", file)
		}
		u.Files = append(u.Files, path.Join(FilesDir, file))
	}
	b.Files = append(b.Files, bundle.File{Path: unit, Mode: 0o644, Data: data})
	b.Units = append(b.Units, u)
	return nil
}
