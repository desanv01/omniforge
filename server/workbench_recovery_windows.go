//go:build windows

package server

import (
	"crypto/sha256"
	"unsafe"

	"golang.org/x/sys/windows"
)

// No machine-wide fallback. Bind both DPAPI operations to the actual process
// token and the expected purpose. Never accept a SID from an HTTP request.
type windowsRecovery struct{}

func (windowsRecovery) protect(purpose string, data []byte, seal bool) ([]byte, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil || len(data) == 0 || len(data) > 4096 {
		return nil, errRecovery
	}
	sid := user.User.Sid.String()
	if sid == "" {
		return nil, errRecovery
	}
	domain := sha256.Sum256([]byte("omniforge/workbench/recovery/v1\x00" + sid + "\x00" + purpose))
	entropy := windows.DataBlob{Size: uint32(len(domain)), Data: &domain[0]}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if seal {
		err = windows.CryptProtectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil || out.Data == nil {
		return nil, errRecovery
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	if out.Size == 0 || out.Size > 4096 {
		return nil, errRecovery
	}
	value := unsafe.Slice(out.Data, int(out.Size))
	defer clear(value)
	return append([]byte(nil), value...), nil
}

// WriteConsole fails for redirected output. Never put the proof on a logging
// stream, pass it to a child process, or send it to the browser.
func showWorkbenchProof(code string) error {
	handle, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	var mode uint32
	if err != nil || windows.GetConsoleMode(handle, &mode) != nil {
		return errRecovery
	}
	message, err := windows.UTF16FromString("OmniForge Workbench local recovery\r\n" +
		"Enter this proof only in your own open Workbench window within 2 minutes.\r\n" +
		"Never share it. Close this window after use.\r\n\r\n" + code + "\r\n")
	if err != nil {
		return errRecovery
	}
	defer clear(message)
	var written uint32
	n := uint32(len(message) - 1)
	if windows.WriteConsole(handle, &message[0], n, &written, nil) != nil || written != n {
		return errRecovery
	}
	return nil
}
