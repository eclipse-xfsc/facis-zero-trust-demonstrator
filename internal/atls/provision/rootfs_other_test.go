//go:build !linux

package provision

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

// On a system other than Linux every entry point of the image measurement refuses, says that it
// needs Linux, and returns no value; it does not touch the archive or the directory it is given.
func TestImageRootfsRefusedWithoutLinux(t *testing.T) {
	dir := t.TempDir()
	digest := "sha256:" + strings.Repeat("ab", 32)
	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, errors.ErrUnsupported) || !strings.Contains(err.Error(), "needs Linux") {
			t.Errorf("%s: err = %v, want the refusal that names Linux", name, err)
		}
		if errors.Is(err, ErrNotTheImage) {
			t.Errorf("%s: the refusal is reported as another image", name)
		}
	}
	sum, err := ImageRootfs("missing.tar", digest, dir+"/rootfs")
	if sum != nil {
		t.Errorf("ImageRootfs returned a value: %x", sum)
	}
	check("ImageRootfs", err)
	sum, err = MeasureImage("missing.tar", digest)
	if sum != nil {
		t.Errorf("MeasureImage returned a value: %x", sum)
	}
	check("MeasureImage", err)
	check("ApplyImage", ApplyImage("missing.tar", digest, dir+"/rootfs"))
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	check("ApplyLayer", ApplyLayer(root, bytes.NewReader(nil)))
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("the directory holds %v (%v), want it untouched", entries, err)
	}
}
