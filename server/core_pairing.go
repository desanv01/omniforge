package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// The local launcher provisions the pairing outside the browsable workspace,
// owns its parent directory and restricts Windows access to the owner. Pin the
// complete file at startup. Changing the destination requires restarting Go.
type corePairing struct {
	base, principal, token string
	digest                 [sha256.Size]byte
	client                 *http.Client
}

func pairingBytes(profile string) []byte {
	if !filepath.IsAbs(profile) || filepath.Clean(profile) != profile {
		return nil
	}
	const maxSize = 4096
	fi, err := os.Lstat(profile)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 1 || fi.Size() > maxSize ||
		(runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0) {
		return nil
	}
	f, err := os.Open(profile)
	if err != nil {
		return nil
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(fi, actual) {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || int64(len(data)) != fi.Size() {
		return nil
	}
	return data
}

func (p *corePairing) current(profile string) bool {
	return p != nil && p.digest == sha256.Sum256(pairingBytes(profile))
}

func canonicalID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func loadCorePairing(profile string) *corePairing {
	data := pairingBytes(profile)
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	fields := map[string]string{}
	for d.More() {
		name, err := d.Token()
		key, ok := name.(string)
		var value string
		if err != nil || !ok || fields[key] != "" || d.Decode(&value) != nil || value == "" {
			return nil
		}
		fields[key] = value
	}
	// Workbench inherits the offline readers, never their pairing files.
	if os.Getenv("OMNIFORGE_WORKBENCH") == "1" {
		if fields["edition"] != "workbench" {
			return nil
		}
		delete(fields, "edition")
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') || len(fields) != 4 || d.Decode(new(any)) != io.EOF {
		return nil
	}
	p := &corePairing{base: fields["base_url"], principal: fields["principal_id"], token: fields["token"], digest: sha256.Sum256(data)}
	u, err := url.Parse(p.base)
	if err != nil || u.Hostname() != "127.0.0.1" || p.base != "https://127.0.0.1:"+u.Port() {
		return nil
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 || strconv.Itoa(int(port)) != u.Port() {
		return nil
	}
	if !canonicalID(p.principal) || len(p.token) < 32 || len(p.token) > 256 {
		return nil
	}
	for _, c := range p.token {
		if c < 33 || c > 126 {
			return nil
		}
	}
	pin, err := hex.DecodeString(fields["tls_sha256"])
	if err != nil || len(pin) != sha256.Size || hex.EncodeToString(pin) != fields["tls_sha256"] {
		return nil
	}
	p.client = &http.Client{
		// No environment proxy, redirects, cookies, compression, connection
		// reuse or transparent retries of writes carrying Idempotency-Key.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       2 * time.Minute,
		Transport: &http.Transport{
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
			TLSHandshakeTimeout: 5 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				// Replace system roots with the exact local leaf. VerifyConnection
				// runs before the transport can send the Bearer credential.
				InsecureSkipVerify: true,
				VerifyConnection: func(state tls.ConnectionState) error {
					if len(state.PeerCertificates) != 1 || sha256.Sum256(state.PeerCertificates[0].Raw) != [32]byte(pin) {
						return errors.New("unexpected local core certificate")
					}
					leaf := state.PeerCertificates[0]
					roots := x509.NewCertPool()
					roots.AddCert(leaf)
					_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"})
					return err
				},
			},
		},
	}
	return p
}
