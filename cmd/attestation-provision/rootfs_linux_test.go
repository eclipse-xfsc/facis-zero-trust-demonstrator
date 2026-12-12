//go:build linux

package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// noImage is an archive that holds no image: an index.json naming no manifest.
func noImage(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	index := `{"schemaVersion":2,"manifests":[]}`
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "index.json", Mode: 0o444, Size: int64(len(index))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(index)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

var someDigest = "sha256:" + strings.Repeat("ab", 32)

// rootfs needs its two flags and refuses an archive that does not hold the image with exit status
// 2. The measurement itself is tested in internal/atls/provision.
func TestRootfsArguments(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(archive, noImage(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rootfs([]string{"--image-archive", archive}); exitCode(err) != 1 {
		t.Errorf("without --digest: %v", err)
	}
	if err := rootfs([]string{"--image-archive", archive, "--digest", someDigest}); exitCode(err) != 2 {
		t.Errorf("an archive without the image: exit %d (%v), want 2", exitCode(err), err)
	}
}

// The command creates its directory in TMPDIR, 0700, before it reads the archive, and removes it.
// The archive is a named pipe: when the command opens it, the directory must already be there.
func TestRootfsDirCreatedBeforeReading(t *testing.T) {
	tmp := t.TempDir()
	archive := filepath.Join(tmp, "image.pipe")
	if err := syscall.Mkfifo(archive, 0o600); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(tmp, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", shared)
	done := make(chan error, 1)
	go func() { done <- rootfs([]string{"--image-archive", archive, "--digest", someDigest}) }()

	var w *os.File
	for deadline := time.Now().Add(10 * time.Second); w == nil; {
		f, err := os.OpenFile(archive, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		switch {
		case err == nil:
			w = f
		case !errors.Is(err, syscall.ENXIO): // ENXIO: the command has not opened it yet
			t.Fatal(err)
		case time.Now().After(deadline):
			t.Fatal("the command never opened the archive")
		default:
			select {
			case err := <-done:
				t.Fatalf("the command ended before reading the archive: %v", err)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if entries, err := os.ReadDir(shared); err != nil || len(entries) != 1 {
		t.Errorf("when the archive is read, TMPDIR holds %v (%v), want the command's directory", entries, err)
	} else if fi, err := os.Lstat(filepath.Join(shared, entries[0].Name())); err != nil || fi.Mode() != os.ModeDir|0o700 {
		t.Errorf("when the archive is read, its directory is %v (%v), want a drwx------ the command made", fi, err)
	}
	if _, err := w.Write(noImage(t)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; exitCode(err) != 2 {
		t.Errorf("an archive without the image: exit %d (%v), want 2", exitCode(err), err)
	}
	if entries, err := os.ReadDir(shared); err != nil || len(entries) != 0 {
		t.Errorf("the command left %v (%v) in TMPDIR", entries, err)
	}
}
