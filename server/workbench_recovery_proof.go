package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const proofFileName = "recovery-proof.bin"

var errRecovery = errors.New("local recovery unavailable")

type recoveryProtection interface {
	protect(purpose string, data []byte, seal bool) ([]byte, error)
}

// Called only by the explicit native helper. The launcher verifies the active
// owner-private session directory. There is no HTTP route to mint this proof.
func ShowWorkbenchRecoveryProof() error {
	file := os.Getenv("OMNIFORGE_CORE_PAIRING_FILE")
	if os.Getenv("OMNIFORGE_WORKBENCH") != "1" || filepath.Base(file) != "pair.json" {
		return errRecovery
	}
	pair := loadCorePairing(file)
	if pair == nil {
		return errRecovery
	}
	code, err := issueWorkbenchProof(file, pair, windowsRecovery{}, time.Now())
	if err != nil {
		return errRecovery
	}
	return showWorkbenchProof(code)
}

func issueWorkbenchProof(file string, pair *corePairing, osUser recoveryProtection, now time.Time) (string, error) {
	if !pair.current(file) {
		return "", errRecovery
	}
	var raw [10]byte
	rand.Read(raw[:])
	code := base32.StdEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(code))
	data := binary.BigEndian.AppendUint64(nil, uint64(now.UnixMilli()))
	data = append(data, digest[:]...)
	sealed, err := osUser.protect("proof:"+string(pair.digest[:]), data, true)
	if err != nil || len(sealed) == 0 || len(sealed) > 4096 {
		return "", errRecovery
	}
	dir := filepath.Dir(file)
	tmp, err := os.CreateTemp(dir, ".proof-*")
	if err != nil {
		return "", errRecovery
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(sealed)
	if closeErr := tmp.Close(); err != nil || closeErr != nil || !pair.current(file) ||
		os.Rename(tmp.Name(), filepath.Join(dir, proofFileName)) != nil {
		return "", errRecovery
	}
	return code, nil
}

func validWorkbenchProof(o *ownerSessions, osUser recoveryProtection, code string, enrolled int64, now time.Time) bool {
	sealed := pairingBytes(filepath.Join(filepath.Dir(o.profile), proofFileName))
	data, err := osUser.protect("proof:"+string(o.pair.digest[:]), sealed, false)
	if err != nil || len(data) != 8+sha256.Size || len(code) != 16 {
		return false
	}
	issued := int64(binary.BigEndian.Uint64(data[:8]))
	digest := sha256.Sum256([]byte(code))
	return issued > enrolled && issued <= now.UnixMilli() && issued > now.Add(-2*time.Minute).UnixMilli() &&
		hmac.Equal(data[8:], digest[:])
}
