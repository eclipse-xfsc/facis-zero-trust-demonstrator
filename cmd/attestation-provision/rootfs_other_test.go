//go:build !linux

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// On a system other than Linux, rootfs still exists and refuses with exit status 1, saying that it
// needs Linux.
func TestRootfsRefusedWithoutLinux(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "image.tar")
	err := rootfs([]string{"--image-archive", archive, "--digest", "sha256:" + strings.Repeat("ab", 32)})
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "needs Linux") {
		t.Errorf("exit %d (%v), want 1 and the refusal that names Linux", exitCode(err), err)
	}
}
