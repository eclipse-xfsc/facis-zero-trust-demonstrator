//go:build !linux

package provision

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
)

// errNeedsLinux is what the image measurement returns on a system other than Linux, on every path:
// it never returns a value there, not even a partial one.
var errNeedsLinux = fmt.Errorf("%w: the rootfs measurement needs Linux, this is %s: it applies the image's owners and "+
	"extended attributes (the capability attribute) as a container runtime on Linux does, and reaches its "+
	"private directory through /proc/self/fd; run it on Linux", errors.ErrUnsupported, runtime.GOOS)

// ImageRootfs refuses: the measurement runs on Linux only (see errNeedsLinux).
func ImageRootfs(_, _, _ string) ([]byte, error) { return nil, errNeedsLinux }

// MeasureImage refuses: the measurement runs on Linux only (see errNeedsLinux).
func MeasureImage(_, _ string) ([]byte, error) { return nil, errNeedsLinux }

// ApplyImage refuses: the extraction runs on Linux only (see errNeedsLinux).
func ApplyImage(_, _, _ string) error { return errNeedsLinux }

// ApplyLayer refuses: the extraction runs on Linux only (see errNeedsLinux).
func ApplyLayer(_ *os.Root, _ io.Reader) error { return errNeedsLinux }
