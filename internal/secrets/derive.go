package secrets

import (
	"crypto/hmac"
	"crypto/sha256"
)

// Derive returns 32 deterministic bytes for one purpose. Give each
// independent credential its own scope, including the identities it binds.
func Derive(secret, scope string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(scope))
	return mac.Sum(nil)
}
