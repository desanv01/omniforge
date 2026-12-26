//go:build !windows

package server

type windowsRecovery struct{}

func (windowsRecovery) protect(string, []byte, bool) ([]byte, error) { return nil, errRecovery }
func showWorkbenchProof(string) error                                { return errRecovery }
