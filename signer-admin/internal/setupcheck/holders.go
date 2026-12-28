package setupcheck

import "fmt"

// HolderNote is the reminder a tool prints with a new approver list of n
// keys of which k must sign: no tool can check who holds a key. It names
// the two limits that hold against k keys in one hand: a locked update
// comes into force only after the change delay, and an update that drops
// a revoked client certificate needs every approver.
func HolderNote(n int, k uint8) string {
	return fmt.Sprintf("approvers: %d keys, approvals_needed %d. The tools cannot tell who holds a key: when one person or one device holds %d of them, that holder alone signs config updates and import orders. "+
		"A locked update still waits for the change delay, and only all %d approvers together drop a revoked client certificate. Give each key to another person, on a device of its own",
		n, k, k, n)
}
