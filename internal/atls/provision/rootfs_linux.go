//go:build linux

package provision

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/Fraunhofer-AISEC/cmc/measure"
)

var imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// The media types an image manifest named by a zone's pin may have, and those of its layers.
const (
	mediaOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	mediaDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
)

var layerCompression = map[string]bool{ // media type -> gzip-compressed
	"application/vnd.oci.image.layer.v1.tar":            false,
	"application/vnd.oci.image.layer.v1.tar+gzip":       true,
	"application/vnd.docker.image.rootfs.diff.tar.gzip": true,
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
}

// ImageRootfs measures the root filesystem of the image that the archive holds under digest
// (sha256:<hex>, the digest of its manifest, the one a zone pins): it checks the archive against
// that digest, applies the image's layers in order into dir (which must not exist; see ApplyImage
// for its parent), and returns
// CMC's measurement of the result (measure.GetRootfsMeasurement), the value a zone's
// rootfs_sha256 holds. The archive is an OCI image layout in a tar whose index.json names the
// digest: a copy from the registry by that digest (oras copy --to-oci-layout, tarred) or `docker
// save` with the containerd image store. `docker save` with Docker's classic image store is refused:
// it names a manifest Docker generates for the uncompressed layers it keeps, whose digest is not the
// registry's, and the registry's manifest covers the compressed layers, which that archive does not
// hold, so the pinned digest cannot be recomputed from it.
//
// The layers are applied as they are, with the owners, modes and extended attributes they carry
// and their whiteouts; nothing is rewritten (tools/measurement-determinism/normalise.sh is not
// used: an image, unlike a Git checkout, records owners and modes, and its digest covers them). It
// must run as root, which owners other than the caller's and the capability attribute need.
func ImageRootfs(archive, digest, dir string) ([]byte, error) {
	if err := ApplyImage(archive, digest, dir); err != nil {
		return nil, err
	}
	return measure.GetRootfsMeasurement(dir)
}

// afterCreate is called with the private directory's path once MeasureImage has created it and
// before it opens it; tests replace it to stand in for another user renaming the path.
var afterCreate = func(string) {}

// procSelfFD is where MeasureImage reaches its open handles; tests point it elsewhere to stand in
// for a system without /proc.
var procSelfFD = "/proc/self/fd"

// MeasureImage is ImageRootfs into a private directory: it creates one under the temporary
// directory (os.MkdirTemp: 0700, a name no one can guess), opens it and refuses it unless what it
// opened is a directory owned by the running user, with no access for others, empty, and still the
// entry at that path (not a symbolic link). From then on it reaches the directory only through the
// open handle (/proc/self/fd/N, which needs /proc), never through the temporary directory's path
// again. The blobs and the tree are under it; it is emptied afterwards and removed when its name
// still names it (otherwise it is left, empty).
//
// Where another local user can rename entries of the temporary directory (a world-writable
// directory without the sticky bit, not the default /tmp), that user cannot redirect a write, owner,
// mode, attribute or removal to a directory that fails those checks, nor change the tree once it is
// opened. A different directory with the same properties (the running user's, 0700, empty) swapped
// in at the name before the open is not told apart: it is used, emptied and removed. The outcome is
// a failed run or the right value, never a write outside a directory only that user can modify,
// except that two runs at once made to share one directory can, by analysis, give a wrong value
// (one run's clean-up cuts short the other's tree) that the other user cannot choose and that a
// re-measurement of the pinned image does not match. Run with a TMPDIR that only the running user
// can modify to rule it out.
func MeasureImage(archive, digest string) (sum []byte, err error) {
	path, err := os.MkdirTemp("", "rootfs-")
	if err != nil {
		return nil, err
	}
	afterCreate(path)
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("the directory created at %s cannot be opened as one (renamed meanwhile?): %w", path, err)
	}
	defer func() { _ = d.Close() }()
	fi, err := ownPrivateDir(d, path)
	if err != nil {
		return nil, err
	}
	held := fmt.Sprintf("%s/%d", procSelfFD, d.Fd())
	defer func() {
		if rerr := removeHeld(d, held, path); err == nil {
			err = rerr
		}
	}()
	if at, err := os.Stat(held); err != nil || !os.SameFile(fi, at) {
		if err == nil {
			err = errors.New("it names another file")
		}
		return nil, fmt.Errorf("the command reaches its private directory through %s, which is not usable here (it needs /proc): %w", held, err)
	}
	if err := d.Chown(os.Geteuid(), os.Getegid()); err != nil {
		return nil, err
	}
	if err := d.Chmod(0o700); err != nil {
		return nil, err
	}
	return ImageRootfs(archive, digest, filepath.Join(held, "rootfs"))
}

// ownPrivateDir refuses the opened d unless it is a directory owned by the running user, with no
// access for others, still the entry at path and empty (see MeasureImage for what this does not
// tell apart), and returns its file information.
func ownPrivateDir(d *os.File, path string) (os.FileInfo, error) {
	fi, err := d.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("%s: no owner to check", path)
	}
	if !fi.IsDir() || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&^0o700 != 0 || fi.Mode()&(os.ModeSetuid|os.ModeSticky) != 0 {
		return nil, fmt.Errorf("%s is not the private directory this command created (mode %v, owner %d)", path, fi.Mode(), st.Uid)
	}
	if at, err := os.Lstat(path); err != nil || !os.SameFile(fi, at) {
		return nil, fmt.Errorf("%s no longer names the directory this command created", path)
	}
	if _, err := d.Readdirnames(1); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s is not the empty directory this command created", path)
	}
	return fi, nil
}

// removeHeld empties the directory d (reached as held) and removes its entry at path when that
// entry is still d. It tries the removal even when the directory could not be emptied (os.Remove
// leaves a directory that is not empty) and returns the first error.
func removeHeld(d *os.File, held, path string) error {
	var first error
	entries, err := os.ReadDir(held)
	if err != nil {
		first = err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(held, e.Name())); err != nil && first == nil {
			first = err
		}
	}
	fi, err := d.Stat()
	if err != nil {
		return errors.Join(first, err)
	}
	if at, err := os.Lstat(path); err == nil && os.SameFile(fi, at) {
		if err := os.Remove(path); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// ApplyImage is the extraction of ImageRootfs, without the measurement. It creates dir 0700 and
// keeps the image's blobs in a temporary directory next to it while it runs, so dir's parent must
// be a directory no other user can modify (MeasureImage's private directory).
func ApplyImage(archive, digest, dir string) error {
	if !imageDigest.MatchString(digest) {
		return fmt.Errorf("digest %q is not sha256:<64 lower-case hex>", digest)
	}
	blobs, err := os.MkdirTemp(filepath.Dir(dir), "image-blobs-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(blobs) }()
	index, err := readLayout(archive, blobs)
	if err != nil {
		return err
	}
	layers, diffIDs, err := resolve(index, blobs, digest)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("the layers must be applied as root, to keep their owners and attributes")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	// The root of the tree is not measured. It is owned by root and 0700, whatever the umask, so
	// that no other local user reaches the image's set-id and capability-bearing files through it.
	if err := os.Chown(dir, 0, 0); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for i, l := range layers {
		if err := applyLayerBlob(root, filepath.Join(blobs, strings.TrimPrefix(l.Digest, "sha256:")), l.MediaType, diffIDs[i]); err != nil {
			return fmt.Errorf("layer %d (%s): %w", i+1, l.Digest, err)
		}
	}
	return nil
}

// readLayout reads the archive: each blob is written under blobs, named by its hex digest, and
// refused when its content does not hash to that name; index.json is returned. Other entries are
// ignored: manifest.json and repositories are not covered by the digest.
func readLayout(archive, blobs string) ([]byte, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var index []byte
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", archive, err)
		}
		name := path.Clean(hdr.Name)
		switch {
		case hdr.Typeflag != tar.TypeReg:
		case name == "index.json":
			if index, err = io.ReadAll(io.LimitReader(tr, 1<<20)); err != nil {
				return nil, err
			}
		case path.Dir(name) == "blobs/sha256":
			hexDigest := path.Base(name)
			if !hex256.MatchString(hexDigest) {
				return nil, fmt.Errorf("%w: blob %s is not named by a sha256 digest", ErrNotTheImage, name)
			}
			if err := writeBlob(tr, filepath.Join(blobs, hexDigest), hexDigest); err != nil {
				return nil, err
			}
		}
	}
	if index == nil {
		return nil, fmt.Errorf("%w: %s has no index.json (an OCI image layout copied from the registry by the digest is needed)", ErrNotTheImage, archive)
	}
	return index, nil
}

func writeBlob(r io.Reader, file, hexDigest string) error {
	out, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), r)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != hexDigest {
		return fmt.Errorf("%w: blob sha256:%s does not hash to its name", ErrNotTheImage, hexDigest)
	}
	return nil
}

// resolve follows the chain from the digest to the layers: index.json names the digest, the
// manifest blob is the digest's (checked as it was read), the manifest names the configuration and
// the layers, and the configuration's diff_ids name each layer's uncompressed content.
func resolve(index []byte, blobs, digest string) ([]descriptor, []string, error) {
	var idx struct {
		Manifests []descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(index, &idx); err != nil {
		return nil, nil, fmt.Errorf("index.json: %w", err)
	}
	var named *descriptor
	var others []string
	for i := range idx.Manifests {
		if idx.Manifests[i].Digest == digest {
			named = &idx.Manifests[i]
		} else {
			others = append(others, fmt.Sprintf("%.80s (%.80s)", idx.Manifests[i].Digest, idx.Manifests[i].MediaType))
		}
	}
	if named == nil {
		return nil, nil, fmt.Errorf("%w: index.json does not name %s; it names %s (an archive of another image, or docker save from Docker's classic image store, which names a manifest it generates for the uncompressed layers instead of the registry's: copy the image from the registry by its digest)",
			ErrNotTheImage, digest, namedList(others))
	}
	if named.MediaType != mediaOCIManifest && named.MediaType != mediaDockerManifest {
		return nil, nil, fmt.Errorf("%w: %s is a %s, not an image manifest (pin the platform's manifest)", ErrNotTheImage, digest, named.MediaType)
	}
	var manifest struct {
		MediaType string       `json:"mediaType"`
		Config    descriptor   `json:"config"`
		Layers    []descriptor `json:"layers"`
	}
	if err := readJSONBlob(blobs, digest, &manifest); err != nil {
		return nil, nil, err
	}
	if manifest.MediaType != "" && manifest.MediaType != named.MediaType {
		return nil, nil, fmt.Errorf("%w: the manifest's media type %s is not the index's %s", ErrNotTheImage, manifest.MediaType, named.MediaType)
	}
	var config struct {
		RootFS struct {
			Type    string   `json:"type"`
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := readJSONBlob(blobs, manifest.Config.Digest, &config); err != nil {
		return nil, nil, err
	}
	if config.RootFS.Type != "layers" || len(config.RootFS.DiffIDs) != len(manifest.Layers) || len(manifest.Layers) == 0 {
		return nil, nil, fmt.Errorf("%w: the configuration's diff_ids do not match the manifest's %d layers", ErrNotTheImage, len(manifest.Layers))
	}
	for i, l := range manifest.Layers {
		if _, ok := layerCompression[l.MediaType]; !ok {
			return nil, nil, fmt.Errorf("layer %d: media type %q is not supported", i+1, l.MediaType)
		}
		if !imageDigest.MatchString(l.Digest) || !imageDigest.MatchString(config.RootFS.DiffIDs[i]) {
			return nil, nil, fmt.Errorf("%w: layer %d is not named by a sha256 digest", ErrNotTheImage, i+1)
		}
		if _, err := os.Stat(filepath.Join(blobs, strings.TrimPrefix(l.Digest, "sha256:"))); err != nil {
			return nil, nil, fmt.Errorf("%w: the archive does not hold layer %d (%s)", ErrNotTheImage, i+1, l.Digest)
		}
	}
	return manifest.Layers, config.RootFS.DiffIDs, nil
}

// namedList is the manifests an index names, for an error message, or "nothing".
func namedList(manifests []string) string {
	if len(manifests) == 0 {
		return "nothing"
	}
	if len(manifests) > 4 {
		return strings.Join(manifests[:4], ", ") + fmt.Sprintf(" and %d more", len(manifests)-4)
	}
	return strings.Join(manifests, ", ")
}

func readJSONBlob(blobs, digest string, v any) error {
	if !imageDigest.MatchString(digest) {
		return fmt.Errorf("%w: %q is not a sha256 digest", ErrNotTheImage, digest)
	}
	raw, err := os.ReadFile(filepath.Join(blobs, strings.TrimPrefix(digest, "sha256:")))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: the archive does not hold blob %s", ErrNotTheImage, digest)
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// applyLayerBlob applies one layer blob, refusing it when its uncompressed content is not diffID.
func applyLayerBlob(root *os.Root, file, mediaType, diffID string) error {
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: the archive does not hold it", ErrNotTheImage)
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	if layerCompression[mediaType] {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer func() { _ = gz.Close() }()
		r = gz
	}
	h := sha256.New()
	if err := ApplyLayer(root, io.TeeReader(r, h)); err != nil {
		return err
	}
	// The rest of the stream (tar padding) belongs to the uncompressed content too.
	if _, err := io.Copy(h, r); err != nil {
		return err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != diffID {
		return fmt.Errorf("%w: its content is %s, the configuration names %s", ErrNotTheImage, got, diffID)
	}
	return nil
}

// The whiteout markers of the OCI image layer format.
const (
	whiteoutPrefix = ".wh."
	whiteoutOpaque = ".wh..wh..opq"
	paxXattr       = "SCHILY.xattr."
)

// ApplyLayer applies one uncompressed layer onto the tree under root, as a container runtime
// unpacks it: entries are created with the owner, mode and extended attributes of their header,
// hard links as links, whiteouts remove what lower layers put there. Every write stays under root
// (os.Root refuses paths and links that leave it). Directories a layer implies without listing
// them are created 0755 and owned by root; one that a lower layer made keeps its owner and mode,
// and an opaque whiteout above it keeps it too. Modification times are not set: CMC's measurement
// sets them to the epoch. An entry it cannot apply as it is (a device, a fifo, a whiteout naming no
// entry) is an error.
func ApplyLayer(root *os.Root, r io.Reader) error {
	created := map[string]bool{} // what this layer put or implies there: an opaque whiteout keeps it
	var opaque []string
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "/"))
		if name == "." {
			continue
		}
		if name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("entry %q leaves the root", hdr.Name)
		}
		dir, base := path.Split(name)
		dir = path.Clean(dir)
		if err := parents(root, dir, created); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		switch {
		case base == whiteoutOpaque:
			opaque = append(opaque, dir)
			continue
		case strings.HasPrefix(base, whiteoutPrefix):
			target := strings.TrimPrefix(base, whiteoutPrefix)
			if target == "" || target == "." || target == ".." {
				return fmt.Errorf("whiteout %q names no entry", hdr.Name)
			}
			if err := root.RemoveAll(path.Join(dir, target)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			continue
		}
		if err := applyEntry(root, name, hdr, tr); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		created[name] = true
	}
	// An opaque directory hides what lower layers put in it, not what this layer did.
	for _, dir := range opaque {
		if err := clearLower(root, dir, created); err != nil {
			return fmt.Errorf("%s: %w", path.Join(dir, whiteoutOpaque), err)
		}
	}
	return nil
}

// parents creates the directories of dir that do not exist, 0755 and owned by root, and marks every
// directory of dir as one this layer implies, so that an opaque whiteout keeps it.
func parents(root *os.Root, dir string, created map[string]bool) error {
	if dir == "." {
		return nil
	}
	p := ""
	for _, part := range strings.Split(dir, "/") {
		p = path.Join(p, part)
		fi, err := root.Lstat(p)
		if err == nil {
			if !fi.IsDir() {
				return fmt.Errorf("%s is not a directory", p)
			}
			created[p] = true
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := root.Mkdir(p, 0o700); err != nil {
			return err
		}
		if err := root.Lchown(p, 0, 0); err != nil {
			return err
		}
		if err := root.Chmod(p, 0o755); err != nil {
			return err
		}
		created[p] = true
	}
	return nil
}

func applyEntry(root *os.Root, name string, hdr *tar.Header, content io.Reader) error {
	existing, err := root.Lstat(name)
	switch {
	case err == nil && existing.IsDir() && hdr.Typeflag == tar.TypeDir:
		// A directory a lower layer made: this layer sets its owner, mode and attributes.
	case err == nil:
		if err := root.RemoveAll(name); err != nil {
			return err
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	switch hdr.Typeflag {
	case tar.TypeDir:
		if existing == nil || !existing.IsDir() {
			if err := root.Mkdir(name, 0o700); err != nil {
				return err
			}
		}
	case tar.TypeReg:
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, content)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	case tar.TypeSymlink:
		for k := range hdr.PAXRecords {
			if strings.HasPrefix(k, paxXattr) {
				return fmt.Errorf("an extended attribute on a symbolic link is not supported (%s)", k)
			}
		}
		if err := root.Symlink(hdr.Linkname, name); err != nil {
			return err
		}
		return root.Lchown(name, hdr.Uid, hdr.Gid)
	case tar.TypeLink:
		// The link shares the target's inode, owner, mode and attributes.
		return root.Link(path.Clean(strings.TrimPrefix(hdr.Linkname, "/")), name)
	default:
		return fmt.Errorf("entry type %q is not supported", hdr.Typeflag)
	}
	// Owner first: changing it clears the set-id bits and the capability attribute.
	if err := root.Lchown(name, hdr.Uid, hdr.Gid); err != nil {
		return err
	}
	if err := root.Chmod(name, hdr.FileInfo().Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky)); err != nil {
		return err
	}
	return setXattrs(root, name, hdr.PAXRecords)
}

// setXattrs sets the extended attributes of the header on name, through a descriptor opened under
// root, so that the attribute lands on the entry the root holds.
func setXattrs(root *os.Root, name string, pax map[string]string) error {
	var keys []string
	for k := range pax {
		if strings.HasPrefix(k, paxXattr) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fd := "/proc/self/fd/" + strconv.Itoa(int(f.Fd()))
	for _, k := range keys {
		if err := syscall.Setxattr(fd, strings.TrimPrefix(k, paxXattr), []byte(pax[k]), 0); err != nil {
			return fmt.Errorf("extended attribute %s: %w", strings.TrimPrefix(k, paxXattr), err)
		}
	}
	return nil
}

// clearLower removes from dir every entry this layer did not create.
func clearLower(root *os.Root, dir string, created map[string]bool) error {
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := path.Join(dir, e.Name())
		if created[p] {
			if e.IsDir() {
				if err := clearLower(root, p, created); err != nil {
					return err
				}
			}
			continue
		}
		if err := root.RemoveAll(p); err != nil {
			return err
		}
	}
	return nil
}
