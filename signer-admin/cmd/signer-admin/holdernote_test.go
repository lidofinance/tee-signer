package main

import (
	"path/filepath"
	"strings"
	"testing"
)

const holderNote = "The tools cannot tell who holds a key"

// setup and the draft of a rotation print that no tool sees who holds an
// approver key; a draft that keeps the approver list does not.
func TestHolderNoteOnNewApproverLists(t *testing.T) {
	dir := t.TempDir()
	conf := writeFile(t, filepath.Join(dir, "setup.conf"), setupText(dir, caDER(t), genesisTime(), lockedText(approvers(t, dir, 3), 2, 0, fee1), names...))
	wantIn(t, mustTool(t, "setup", "-out", filepath.Join(dir, "setups"), conf), "approvers: 3 keys, approvals_needed 2. "+holderNote)

	fc := newFakeCluster(t)
	mustTool(t, "pin", "-cluster", fc.cluster)
	rot := writeFile(t, fc.path("rotation.conf"), lockedText(fc.keys, 3, 0, fee1))
	out := mustTool(t, "draft", "-cluster", fc.cluster, "-group", "locked", "-out", fc.path("rotation.bin"), rot)
	wantIn(t, out, "rotation: ", "approvers: 4 keys, approvals_needed 3. "+holderNote)

	keep := writeFile(t, fc.path("keep.conf"), lockedText(fc.keys[:3], 2, 0, fee1, fee2))
	if out := mustTool(t, "draft", "-cluster", fc.cluster, "-group", "locked", "-out", fc.path("keep.bin"), keep); strings.Contains(out, holderNote) {
		t.Fatalf("a draft that keeps the list prints the note:\n%s", out)
	}
}
