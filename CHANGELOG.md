# Changelog

## [0.9.0](https://github.com/dfjay/princo/compare/v0.8.0...v0.9.0) (2026-12-30)


### Features

* automate source-specific FRP firewall rules on NixOS ([#79](https://github.com/dfjay/princo/issues/79)) ([f06879e](https://github.com/dfjay/princo/commit/f06879ec7d5da20aec8f03857f787e840d3f32ab))


### Bug Fixes

* **nix:** allow loopback connections for Go tests on Darwin ([b9e9a5c](https://github.com/dfjay/princo/commit/b9e9a5caaa456c90e60d69a6b951081d1a4ee9cc))

## [0.8.0](https://github.com/dfjay/princo/compare/v0.7.0...v0.8.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* **subscription:** choose where profiles get rule sets ([#61](https://github.com/dfjay/princo/issues/61))
* serve Reality over gRPC, and name members by a label ([#59](https://github.com/dfjay/princo/issues/59))

### Features

* add FRP reverse tunnels and streamline v1 fleet configuration ([#78](https://github.com/dfjay/princo/issues/78)) ([6e49a13](https://github.com/dfjay/princo/commit/6e49a13e72bb0cb885d4abc6c1a7567370c10c2c))
* serve Reality over gRPC, and name members by a label ([#59](https://github.com/dfjay/princo/issues/59)) ([bd0480d](https://github.com/dfjay/princo/commit/bd0480d26750a96d4cccab009a836ef4afe56e5b))
* **subscription:** choose where profiles get rule sets ([#61](https://github.com/dfjay/princo/issues/61)) ([c489330](https://github.com/dfjay/princo/commit/c489330a8dc499401ae3c327ae863001ca59de39))
* support named exits, external proxies and multi-hop routing ([#77](https://github.com/dfjay/princo/issues/77)) ([7ee5430](https://github.com/dfjay/princo/commit/7ee5430e856c32569a352535926737bcf330c7a0))


### Bug Fixes

* **client:** route direct subscription domains outside the proxy ([afe1e65](https://github.com/dfjay/princo/commit/afe1e65de1f4aedea99ca6aa0823c2d6f9cfaa7e))

## [0.7.0](https://github.com/dfjay/princo/compare/v0.6.0...v0.7.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* let the engine and the subscription site share a certificate ([#56](https://github.com/dfjay/princo/issues/56))
* **subscription:** serve the site under independent domains ([#54](https://github.com/dfjay/princo/issues/54))

### Features

* **client:** offer a group's nodes through relay nodes ([#58](https://github.com/dfjay/princo/issues/58)) ([6d10a89](https://github.com/dfjay/princo/commit/6d10a89ed9029bed14069a59b7d73199ed772706))
* let the engine and the subscription site share a certificate ([#56](https://github.com/dfjay/princo/issues/56)) ([7149b5d](https://github.com/dfjay/princo/commit/7149b5dbc2dd2caa1b0696d6c07986a9bc56248b))
* **monitor:** send reports through nodes that reach the channel ([#50](https://github.com/dfjay/princo/issues/50)) ([169cc10](https://github.com/dfjay/princo/commit/169cc1048dfc1f1325c2a0fff29a827cd882aa01))
* **subscription:** decide in fleet how profiles fetch rule sets ([#57](https://github.com/dfjay/princo/issues/57)) ([9911dd5](https://github.com/dfjay/princo/commit/9911dd53b29e721ade2f931175843092d78e1fdc))
* **subscription:** serve the site under independent domains ([#54](https://github.com/dfjay/princo/issues/54)) ([e64c059](https://github.com/dfjay/princo/commit/e64c059cf8b54e4f879b67a3174814ff61cb542a))


### Bug Fixes

* **client:** fetch rule sets directly when a relay serves the subscription domain ([33a4a71](https://github.com/dfjay/princo/commit/33a4a71f5c684230c0d4f698bbe7deae948f0f5c))

## [0.6.0](https://github.com/dfjay/princo/compare/v0.5.0...v0.6.0) (2026-11-15)


### Features

* certificates: wildcards over DNS-01 and certificates from secrets ([#42](https://github.com/dfjay/princo/issues/42)) ([b5eac4e](https://github.com/dfjay/princo/commit/b5eac4e110be34eecbcdd2455042ec1a422f20b7))
* **client:** refuse IPv6 to direct traffic on networks without it ([#48](https://github.com/dfjay/princo/issues/48)) ([bbacdbb](https://github.com/dfjay/princo/commit/bbacdbbe1cefca3d5fd4402530b49babdf297064))
* monitor nodes and report to Telegram or a webhook ([#49](https://github.com/dfjay/princo/issues/49)) ([59207ef](https://github.com/dfjay/princo/commit/59207efbf34fcbfe3e615cc22ee03d8a1e8d351d))
* real client addresses behind the multiplexer, and princo stats ([#44](https://github.com/dfjay/princo/issues/44)) ([1d70c57](https://github.com/dfjay/princo/commit/1d70c57641fb15bc71b6a4eb89e5e4ce3b6b5c08))
* Reality self-steal: reality.target ([#40](https://github.com/dfjay/princo/issues/40)) ([b8f0299](https://github.com/dfjay/princo/commit/b8f0299d50346e48f3d9f5ca50e95b54edbb5b87))


### Bug Fixes

* **deploy:** reload nginx when the node stops serving sites ([#43](https://github.com/dfjay/princo/issues/43)) ([b109897](https://github.com/dfjay/princo/commit/b109897770a09c2cb90ad2fc68d9a6aef83d3141))

## [0.5.0](https://github.com/dfjay/princo/compare/v0.4.0...v0.5.0) (2026-11-03)


### ⚠ BREAKING CHANGES

* per-user client profiles and client platforms ([#39](https://github.com/dfjay/princo/issues/39))
* merge several config files ([#38](https://github.com/dfjay/princo/issues/38))

### Features

* configurable log levels for nodes and client profiles ([#34](https://github.com/dfjay/princo/issues/34)) ([7d199fe](https://github.com/dfjay/princo/commit/7d199febf11011b3e1559591508addf110170cf8))
* merge several config files ([#38](https://github.com/dfjay/princo/issues/38)) ([8d0150c](https://github.com/dfjay/princo/commit/8d0150c337f912f456171a3d431bf0995e7448e8))
* per-user client profiles and client platforms ([#39](https://github.com/dfjay/princo/issues/39)) ([85a1599](https://github.com/dfjay/princo/commit/85a1599c01e8a8c0a82271a4749d83736275390e))


### Bug Fixes

* **nix:** room for more than a couple of users on the multiplexer ([#37](https://github.com/dfjay/princo/issues/37)) ([23789f4](https://github.com/dfjay/princo/commit/23789f4edfe69a664b20bd127832854679477987))
* query the node's DNS directly, not through the egress ([#33](https://github.com/dfjay/princo/issues/33)) ([55799e1](https://github.com/dfjay/princo/commit/55799e128bc36e7740000bc78e2a96214031811e))

## [0.4.0](https://github.com/dfjay/princo/compare/v0.3.0...v0.4.0) (2026-11-02)


### ⚠ BREAKING CHANGES

* build every rule set from one fleet-wide rule_data

### Features

* build every rule set from one fleet-wide rule_data ([7a44184](https://github.com/dfjay/princo/commit/7a44184d6b4588af922d6137dac8e1004288ca70))
* let nodes pick the WARP endpoint ([#30](https://github.com/dfjay/princo/issues/30)) ([892093e](https://github.com/dfjay/princo/commit/892093e18390ff62535b98d244a203f1eb5d62c8))

## [0.3.0](https://github.com/dfjay/princo/compare/v0.2.0...v0.3.0) (2026-10-22)


### ⚠ BREAKING CHANGES

* leave accepting Let's Encrypt's terms to the host
* xray 26.10.21, engines from princo's nixpkgs ([#23](https://github.com/dfjay/princo/issues/23))
* optional Hysteria2 obfuscation, hysteria2 instead of hy2 ([#22](https://github.com/dfjay/princo/issues/22))

### Features

* groups can pick their fastest working node ([aa94234](https://github.com/dfjay/princo/commit/aa94234c4dfb1c1b10f6b2c47e7df2bded41ae70))
* harden the engine's systemd unit ([f26de16](https://github.com/dfjay/princo/commit/f26de161e5eb75809ade0bd9f63d1d26604fc03d))
* leave accepting Let's Encrypt's terms to the host ([f26de16](https://github.com/dfjay/princo/commit/f26de161e5eb75809ade0bd9f63d1d26604fc03d))
* match sniffed protocols in rules ([aa94234](https://github.com/dfjay/princo/commit/aa94234c4dfb1c1b10f6b2c47e7df2bded41ae70))
* optional Hysteria2 obfuscation, hysteria2 instead of hy2 ([#22](https://github.com/dfjay/princo/issues/22)) ([416dcc6](https://github.com/dfjay/princo/commit/416dcc6245000bdc29fd366fb431f8662df29f2c))
* princo init, secret gen and user commands ([#20](https://github.com/dfjay/princo/issues/20)) ([84ef619](https://github.com/dfjay/princo/commit/84ef619279c4152b5ca33828bc7ac5a3c7095b4d))
* sing-box VLESS users carry their names ([aa94234](https://github.com/dfjay/princo/commit/aa94234c4dfb1c1b10f6b2c47e7df2bded41ae70))
* subscriptions name themselves and link to their QR page ([aa94234](https://github.com/dfjay/princo/commit/aa94234c4dfb1c1b10f6b2c47e7df2bded41ae70))
* WARP accounts can set their reserved bytes ([aa94234](https://github.com/dfjay/princo/commit/aa94234c4dfb1c1b10f6b2c47e7df2bded41ae70))
* xray 26.10.21, engines from princo's nixpkgs ([#23](https://github.com/dfjay/princo/issues/23)) ([5168f96](https://github.com/dfjay/princo/commit/5168f96529220d4cc52721b9a3eb4fcddd4aeb58))


### Bug Fixes

* close the ufw ports a node no longer uses ([f26de16](https://github.com/dfjay/princo/commit/f26de161e5eb75809ade0bd9f63d1d26604fc03d))
* engine reads its files by group, nginx logs no subscriptions ([88b0a59](https://github.com/dfjay/princo/commit/88b0a595dd6747cc1477e0415ee4b787fdff7629))
* idle tunnels outlast nginx's 10-minute timeout ([f26de16](https://github.com/dfjay/princo/commit/f26de161e5eb75809ade0bd9f63d1d26604fc03d))
* IP rules match the addresses of domains ([88b0a59](https://github.com/dfjay/princo/commit/88b0a595dd6747cc1477e0415ee4b787fdff7629))
* keep users off sing-box nodes' private networks ([88b0a59](https://github.com/dfjay/princo/commit/88b0a595dd6747cc1477e0415ee4b787fdff7629))
* open the ufw address family the host lacks ([7886228](https://github.com/dfjay/princo/commit/788622897efe2c8a269bff5fd64a7e165ba6b89b))
* profiles drop the Clash API and log only warnings ([aa94234](https://github.com/dfjay/princo/commit/aa94234c4dfb1c1b10f6b2c47e7df2bded41ae70))
* refuse Hysteria2 on a node addressed by IP ([aa94234](https://github.com/dfjay/princo/commit/aa94234c4dfb1c1b10f6b2c47e7df2bded41ae70))
* xray rule sets match their checksums and NixOS's source ([f26de16](https://github.com/dfjay/princo/commit/f26de161e5eb75809ade0bd9f63d1d26604fc03d))

## [0.2.0](https://github.com/dfjay/princo/compare/v0.1.1...v0.2.0) (2026-10-21)


### Features

* pin the engines' versions ([#18](https://github.com/dfjay/princo/issues/18)) ([77fb639](https://github.com/dfjay/princo/commit/77fb6391bc58fef20497105464c136ed6ec8b621))
* princo deploy for Debian and Ubuntu ([#15](https://github.com/dfjay/princo/issues/15)) ([7fd5758](https://github.com/dfjay/princo/commit/7fd57589a2f7a42eb4afd64ca8f0d3fd1f1eaec6))
* xray engine with VLESS over XHTTP ([#17](https://github.com/dfjay/princo/issues/17)) ([1d5e5da](https://github.com/dfjay/princo/commit/1d5e5da65be49e2a2102324b0bbb35fc47968803))

## [0.1.1](https://github.com/dfjay/princo/compare/v0.1.0...v0.1.1) (2026-10-20)


### Bug Fixes

* hidden secret input, refuse vhosts on the mux port, strict names ([#12](https://github.com/dfjay/princo/issues/12)) ([88e03a2](https://github.com/dfjay/princo/commit/88e03a2c4ec6bc4d6bba557d86733f51d582c5e3))

## 0.1.0 (2026-10-19)


### Features

* **config:** princo.yaml schema v1 ([8d5c7b5](https://github.com/dfjay/princo/commit/8d5c7b5d5bdb9451b5b787329d74f6e91dc3244a))
* **fleet:** resolved fleet model with defaults, secrets and validation ([bef0e6e](https://github.com/dfjay/princo/commit/bef0e6e0421a79e18aa184a15236bb5ecdfea26d))
* project skeleton with cobra CLI ([8b7e2a8](https://github.com/dfjay/princo/commit/8b7e2a8ee286f4995194e8154328fff780548191))
* releases, vendored dependencies, config reference ([#8](https://github.com/dfjay/princo/issues/8)) ([796b49c](https://github.com/dfjay/princo/commit/796b49c82eb25bcd75c71f08aed1da6611735451))
* run fleet nodes on NixOS ([#6](https://github.com/dfjay/princo/issues/6)) ([68f5bf5](https://github.com/dfjay/princo/commit/68f5bf5643fcae3e1513ac4bb094bcf80c555587))
* **secrets:** age-encrypted secrets store and princo secret ([c3c178a](https://github.com/dfjay/princo/commit/c3c178ac39a09dfdb5ae2023c58e7721b14de033))
* **secrets:** read secrets from sops files ([ef33406](https://github.com/dfjay/princo/commit/ef33406e57e3908b4459a0f32646c5271bfb7ae5))
* **singbox:** render server configs and client profiles ([d7e091c](https://github.com/dfjay/princo/commit/d7e091c8cdf0ae04071011bc155c7538f42e46e5))
* subscription links per user, plan without a host builder ([#7](https://github.com/dfjay/princo/issues/7)) ([5d4a8c2](https://github.com/dfjay/princo/commit/5d4a8c2d9e41e449fc6234a6a839b8412c178c9c))
* subscription share links and princo render ([8be3a1b](https://github.com/dfjay/princo/commit/8be3a1bb437f20ed0468463a258e0ce4e998d75c))
