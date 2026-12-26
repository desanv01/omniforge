package main

import (
	"fmt"
	"os"

	"github.com/desanv01/omniforge/server"
)

func runWorkbenchRecoveryProof() int {
	if server.ShowWorkbenchRecoveryProof() != nil {
		fmt.Fprintln(os.Stderr, "Local recovery proof unavailable. Check the active Workbench session and use an interactive Windows console.")
		return 1
	}
	return 0
}
