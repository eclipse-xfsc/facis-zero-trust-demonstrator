//go:build linux

package provision

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Fraunhofer-AISEC/cmc/measure"
)

// fixtureRootfs is the rootfs digest of the two-layer fixture image below. It pins what the
// extraction and CMC's measurement give together; a change of it is a change of the published value.
const fixtureRootfs = "b0c8331e85c41528339256ce1700b589b366ebc9110044a69e8f62b2ce99111b"

// capability is a security.capability value (VFS_CAP_REVISION_2, effective, CAP_NET_BIND_SERVICE
// permitted), the attribute `setcap cap_net_bind_service+ep` writes.
func capability() string {
	b := make([]byte, 20)
	binary.LittleEndian.PutUint32(b[0:], 0x02000000|0x1)
	binary.LittleEndian.PutUint32(b[4:], 1<<10)
	return string(b)
}

type entry struct {
	hdr     tar.Header
	content string
}

func dirEntry(name string, mode int64, uid int) entry {
	return entry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: mode, Uid: uid, Gid: uid}}
}

func fileEntry(name, content string, mode int64, uid int) entry {
	return entry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Uid: uid, Gid: uid, Size: int64(len(content))}, content: content}
}

// fixtureLayers: a file owned by 65532, a capability attribute, a set-uid file, a hard link, a
// symbolic link, a file under directories the layer does not list, a file the second layer whites
// out and a directory it makes opaque.
func fixtureLayers() [][]entry {
	capFile := fileEntry("app/cap", "binary with a capability", 0o755, 0)
	capFile.hdr.PAXRecords = map[string]string{"SCHILY.xattr.security.capability": capability()}
	return [][]entry{
		{
			dirEntry("app/", 0o755, 0),
			fileEntry("app/owned", "owned by 65532", 0o640, 65532),
			capFile,
			fileEntry("app/gone", "whited out above", 0o644, 0),
			{hdr: tar.Header{Typeflag: tar.TypeLink, Name: "app/link", Linkname: "app/owned"}},
			{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "bin", Linkname: "app", Mode: 0o777}},
			fileEntry("etc/implied/conf", "parents not listed", 0o644, 0),
			dirEntry("opq/", 0o755, 0),
			fileEntry("opq/old", "hidden by the opaque whiteout", 0o644, 0),
		},
		{
			fileEntry("app/.wh.gone", "", 0o644, 0),
			fileEntry("app/suid", "set-uid", 0o4755, 0),
			dirEntry("opq/", 0o750, 65532),
			fileEntry("opq/new", "kept", 0o600, 65532),
			fileEntry("opq/.wh..wh..opq", "", 0o644, 0),
		},
	}
}

func layerTar(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := e.hdr
		h.Format = tar.FormatPAX
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// imageArchive writes an OCI image layout tar of layers, as a copy from the registry (or docker save
// with the containerd image store) writes it, gzip-compressed layers, and returns its
// path and the manifest digest. tamper, when set, changes the archive after the digests are taken.
func imageArchive(t *testing.T, layers [][]entry, tamper func(blobs map[string][]byte, manifest *map[string]any, config *map[string]any)) (string, string) {
	t.Helper()
	blobs := map[string][]byte{}
	var layerDescs []any
	var diffIDs []any
	for _, l := range layers {
		raw := layerTar(t, l)
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		if _, err := zw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		d := digestOf(gz.Bytes())
		blobs[d] = gz.Bytes()
		layerDescs = append(layerDescs, map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": d, "size": gz.Len()})
		diffIDs = append(diffIDs, digestOf(raw))
	}
	config := map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{"User": "65532:65532"},
		"rootfs": map[string]any{"type": "layers", "diff_ids": diffIDs}}
	manifest := map[string]any{"schemaVersion": 2, "mediaType": mediaOCIManifest, "layers": layerDescs}
	if tamper != nil {
		tamper(blobs, &manifest, &config)
	}
	configRaw, _ := json.Marshal(config)
	blobs[digestOf(configRaw)] = configRaw
	manifest["config"] = map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digestOf(configRaw), "size": len(configRaw)}
	manifestRaw, _ := json.Marshal(manifest)
	digest := digestOf(manifestRaw)
	blobs[digest] = manifestRaw
	index, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []any{
		map[string]any{"mediaType": mediaOCIManifest, "digest": digest, "size": len(manifestRaw)}}})

	path := filepath.Join(t.TempDir(), "image.tar")
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	add := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o444, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	add("index.json", index)
	for d, b := range blobs {
		add("blobs/sha256/"+strings.TrimPrefix(d, "sha256:"), b)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, digest
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("applying layers keeps owners and the capability attribute: run as root (CI runs these with sudo)")
	}
}

// handBuilt is the tree the fixture must give, made with plain file system calls.
func handBuilt(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "hand")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	file := func(name, content string, mode os.FileMode, uid int) {
		p := filepath.Join(dir, name)
		must(os.WriteFile(p, []byte(content), 0o600))
		must(os.Lchown(p, uid, uid))
		must(os.Chmod(p, mode))
	}
	mkdir := func(name string, mode os.FileMode, uid int) {
		p := filepath.Join(dir, name)
		must(os.Mkdir(p, 0o700))
		must(os.Lchown(p, uid, uid))
		must(os.Chmod(p, mode))
	}
	must(os.Mkdir(dir, 0o755))
	mkdir("app", 0o755, 0)
	file("app/owned", "owned by 65532", 0o640, 65532)
	file("app/cap", "binary with a capability", 0o755, 0)
	must(syscall.Setxattr(filepath.Join(dir, "app/cap"), "security.capability", []byte(capability()), 0))
	must(os.Link(filepath.Join(dir, "app/owned"), filepath.Join(dir, "app/link")))
	file("app/suid", "set-uid", 0o755|os.ModeSetuid, 0)
	must(os.Symlink("app", filepath.Join(dir, "bin")))
	mkdir("etc", 0o755, 0)
	mkdir("etc/implied", 0o755, 0)
	file("etc/implied/conf", "parents not listed", 0o644, 0)
	mkdir("opq", 0o750, 65532)
	file("opq/new", "kept", 0o600, 65532)
	return dir
}

func measureDir(t *testing.T, dir string) string {
	t.Helper()
	sum, err := measure.GetRootfsMeasurement(dir)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sum)
}

// The command's measurement of the fixture is the fixed value, and the tree it applies is the one
// built by hand: owners, modes, the attribute, the link, the whiteouts.
func TestImageRootfsFixture(t *testing.T) {
	needRoot(t)
	archive, digest := imageArchive(t, fixtureLayers(), nil)
	dir := filepath.Join(t.TempDir(), "rootfs")
	sum, err := ImageRootfs(archive, digest, dir)
	if err != nil {
		t.Fatal(err)
	}
	got := hex.EncodeToString(sum)
	if want := measureDir(t, handBuilt(t)); got != want {
		t.Errorf("applied tree measures %s, the hand-built tree %s", got, want)
	}
	if got != fixtureRootfs {
		t.Errorf("rootfs = %s, want the fixed %s", got, fixtureRootfs)
	}
	for _, gone := range []string{"app/gone", "opq/old"} {
		if _, err := os.Lstat(filepath.Join(dir, gone)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s survived its whiteout: %v", gone, err)
		}
	}
	fi, err := os.Lstat(filepath.Join(dir, "app/owned"))
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != 65532 || st.Gid != 65532 || st.Nlink != 2 {
		t.Errorf("app/owned: uid %d gid %d links %d, want 65532 65532 2", st.Uid, st.Gid, st.Nlink)
	}
}

// Two independent unpackings of one image, into two directories under two umasks, give one value,
// the fixed one (design decision 2, the condition of its acceptance).
func TestImageRootfsTwoUnpackings(t *testing.T) {
	needRoot(t)
	archive, digest := imageArchive(t, fixtureLayers(), nil)
	var sums []string
	for _, umask := range []int{0o022, 0o077} {
		old := syscall.Umask(umask)
		sum, err := ImageRootfs(archive, digest, filepath.Join(t.TempDir(), "rootfs"))
		syscall.Umask(old)
		if err != nil {
			t.Fatal(err)
		}
		sums = append(sums, hex.EncodeToString(sum))
	}
	if sums[0] != sums[1] || sums[0] != fixtureRootfs {
		t.Errorf("unpackings measure %s and %s, want both %s", sums[0], sums[1], fixtureRootfs)
	}
}

// The root of the applied tree, at a path the caller gives, is root's and 0700 under a permissive
// umask: no other local user reaches the image's set-id files through it. The root is not measured,
// so the value stays the fixed one (the hand-built tree's root is 0755).
func TestImageRootfsPrivateRoot(t *testing.T) {
	needRoot(t)
	archive, digest := imageArchive(t, fixtureLayers(), nil)
	dir := filepath.Join(t.TempDir(), "given")
	old := syscall.Umask(0o002)
	err := ApplyImage(archive, digest, dir)
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); fi.Mode() != os.ModeDir|0o700 || st.Uid != 0 || st.Gid != 0 {
		t.Errorf("root of the tree: mode %v uid %d gid %d, want drwx------ 0 0", fi.Mode(), st.Uid, st.Gid)
	}
	if got := measureDir(t, dir); got != fixtureRootfs {
		t.Errorf("rootfs = %s, want the fixed %s", got, fixtureRootfs)
	}
}

// Owners come from the image: the same tree with every owner set to 0:0 measures differently.
func TestImageRootfsOwnersFromImage(t *testing.T) {
	needRoot(t)
	archive, digest := imageArchive(t, fixtureLayers(), nil)
	dir := filepath.Join(t.TempDir(), "rootfs")
	if err := ApplyImage(archive, digest, dir); err != nil {
		t.Fatal(err)
	}
	if got := measureDir(t, dir); got != fixtureRootfs {
		t.Fatalf("rootfs = %s, want %s", got, fixtureRootfs)
	}
	err := filepath.Walk(dir, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, 0, 0)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := measureDir(t, dir); got == fixtureRootfs {
		t.Error("the tree with owners 0:0 measures as the image's")
	}
}

// An archive of another image, or one whose content does not match its digests, is refused.
func TestImageRootfsRefuses(t *testing.T) {
	other := "sha256:" + strings.Repeat("0", 64)
	archive, _ := imageArchive(t, fixtureLayers(), nil)
	cases := map[string]func() (string, string){
		"another digest": func() (string, string) { return archive, other },
		"a layer that is not its diff_id": func() (string, string) {
			return imageArchive(t, fixtureLayers(), func(_ map[string][]byte, _ *map[string]any, config *map[string]any) {
				(*config)["rootfs"].(map[string]any)["diff_ids"].([]any)[0] = other
			})
		},
		"fewer diff_ids than layers": func() (string, string) {
			return imageArchive(t, fixtureLayers(), func(_ map[string][]byte, _ *map[string]any, config *map[string]any) {
				ids := (*config)["rootfs"].(map[string]any)["diff_ids"].([]any)
				(*config)["rootfs"].(map[string]any)["diff_ids"] = ids[:1]
			})
		},
		"a blob that does not hash to its name": func() (string, string) {
			return imageArchive(t, fixtureLayers(), func(blobs map[string][]byte, manifest *map[string]any, _ *map[string]any) {
				d := (*manifest)["layers"].([]any)[0].(map[string]any)["digest"].(string)
				blobs[d] = append([]byte{}, blobs[d]...)
				blobs[d][len(blobs[d])-1] ^= 1
			})
		},
		"a missing layer": func() (string, string) {
			return imageArchive(t, fixtureLayers(), func(blobs map[string][]byte, manifest *map[string]any, _ *map[string]any) {
				delete(blobs, (*manifest)["layers"].([]any)[1].(map[string]any)["digest"].(string))
			})
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			a, d := mk()
			if os.Geteuid() != 0 && name == "a layer that is not its diff_id" {
				t.Skip("the diff_id is checked as the layer is applied, as root")
			}
			err := ApplyImage(a, d, filepath.Join(t.TempDir(), "rootfs"))
			if !errors.Is(err, ErrNotTheImage) {
				t.Errorf("err = %v, want ErrNotTheImage", err)
			}
		})
	}
}

// classicForm rewrites the registry-form archive as `docker save` writes it from Docker's classic
// image store: the same configuration, the layers uncompressed, and a manifest generated for them
// that index.json names instead of the registry's. It returns the path and that manifest's digest.
func classicForm(t *testing.T, archive string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	index, err := readLayout(archive, dir)
	if err != nil {
		t.Fatal(err)
	}
	var idx struct {
		Manifests []descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(index, &idx); err != nil || len(idx.Manifests) != 1 {
		t.Fatalf("index.json: %v (%d manifests)", err, len(idx.Manifests))
	}
	var manifest struct {
		Config descriptor   `json:"config"`
		Layers []descriptor `json:"layers"`
	}
	if err := readJSONBlob(dir, idx.Manifests[0].Digest, &manifest); err != nil {
		t.Fatal(err)
	}
	read := func(d string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, strings.TrimPrefix(d, "sha256:")))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	blobs := map[string][]byte{manifest.Config.Digest: read(manifest.Config.Digest)}
	var layers []any
	for _, l := range manifest.Layers {
		zr, err := gzip.NewReader(bytes.NewReader(read(l.Digest)))
		if err != nil {
			t.Fatal(err)
		}
		var raw bytes.Buffer
		if _, err := raw.ReadFrom(zr); err != nil {
			t.Fatal(err)
		}
		blobs[digestOf(raw.Bytes())] = raw.Bytes()
		layers = append(layers, map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digestOf(raw.Bytes()), "size": raw.Len()})
	}
	generated, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaOCIManifest,
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": manifest.Config.Digest, "size": len(blobs[manifest.Config.Digest])},
		"layers": layers})
	digest := digestOf(generated)
	blobs[digest] = generated
	classicIndex, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{"mediaType": mediaOCIManifest, "digest": digest, "size": len(generated)}}})
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	add := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	add("oci-layout", []byte(`{"imageLayoutVersion": "1.0.0"}`))
	add("index.json", classicIndex)
	add("manifest.json", []byte(`[{"Config":"blobs/sha256/`+strings.TrimPrefix(manifest.Config.Digest, "sha256:")+`"}]`))
	for d, b := range blobs {
		add("blobs/sha256/"+strings.TrimPrefix(d, "sha256:"), b)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "classic.tar")
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, digest
}

// The pinned image as docker save writes it from the classic image store, the same configuration and
// the same layers uncompressed, is refused for the pin: its index.json names the manifest Docker
// generated, and the error says what it names. The archive itself is a sound layout: under the
// generated manifest's own digest its chain resolves. No root is needed: the refusal comes before
// any layer is applied.
func TestImageRootfsRefusesClassicStoreSave(t *testing.T) {
	archive, pinned := imageArchive(t, fixtureLayers(), nil)
	classic, generated := classicForm(t, archive)
	err := ApplyImage(classic, pinned, filepath.Join(t.TempDir(), "rootfs"))
	if !errors.Is(err, ErrNotTheImage) {
		t.Fatalf("err = %v, want ErrNotTheImage", err)
	}
	if want := "index.json does not name " + pinned + "; it names " + generated + " (" + mediaOCIManifest + ")"; !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want it to contain %q", err, want)
	}
	blobs := t.TempDir()
	index, err := readLayout(classic, blobs)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolve(index, blobs, generated); err != nil {
		t.Errorf("the classic-store archive under its own manifest's digest: %v", err)
	}
}

// A layer entry or link that leaves the root is refused.
func TestApplyLayerStaysUnderRoot(t *testing.T) {
	needRoot(t)
	for name, layer := range map[string][]entry{
		"a dot-dot path": {fileEntry("../escape", "x", 0o644, 0)},
		"a write through a symbolic link": {
			{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "out", Linkname: "/tmp", Mode: 0o777}},
			fileEntry("out/escape", "x", 0o644, 0),
		},
		"a hard link to outside": {{hdr: tar.Header{Typeflag: tar.TypeLink, Name: "l", Linkname: "../../etc/passwd"}}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			if err := ApplyLayer(root, bytes.NewReader(layerTar(t, layer))); err == nil {
				t.Error("the layer was applied")
			}
			if _, err := os.Lstat("/tmp/escape"); err == nil {
				t.Error("/tmp/escape was written")
			}
		})
	}
}

// tree lists the paths under dir, sorted, without dir itself.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var got []string
	err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != dir {
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			got = append(got, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// applyLayers applies each layer in order into a new directory and returns it.
func applyLayers(t *testing.T, layers ...[]entry) (string, error) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for _, l := range layers {
		if err := ApplyLayer(root, bytes.NewReader(layerTar(t, l))); err != nil {
			return dir, err
		}
	}
	return dir, nil
}

// An opaque whiteout hides what lower layers put in the directory, not a file of the same layer
// under a lower directory the layer implies without listing it, whichever comes first. That
// directory keeps the lower layer's owner and mode.
func TestApplyLayerOpaqueKeepsImpliedParent(t *testing.T) {
	needRoot(t)
	lower := []entry{
		dirEntry("a/", 0o755, 0),
		dirEntry("a/b/", 0o750, 65532),
		fileEntry("a/b/old", "lower", 0o644, 0),
		fileEntry("a/keep", "lower", 0o644, 0),
	}
	opaque := fileEntry("a/.wh..wh..opq", "", 0o644, 0)
	added := fileEntry("a/b/new", "upper", 0o644, 0)
	for name, upper := range map[string][]entry{
		"the marker first": {opaque, added},
		"the marker last":  {added, opaque},
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := applyLayers(t, lower, upper)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(tree(t, dir), " ")
			if want := "a a/b a/b/new"; got != want {
				t.Errorf("tree = [%s], want [%s]", got, want)
			}
			fi, err := os.Lstat(filepath.Join(dir, "a/b"))
			if err != nil {
				t.Fatal(err)
			}
			if st := fi.Sys().(*syscall.Stat_t); st.Uid != 65532 || fi.Mode().Perm() != 0o750 {
				t.Errorf("a/b: uid %d mode %o, want the lower layer's 65532 750", st.Uid, fi.Mode().Perm())
			}
		})
	}
}

// A whiteout whose name is empty or a dot entry names nothing to remove and is refused; its
// directory stays.
func TestApplyLayerRefusesEmptyWhiteout(t *testing.T) {
	needRoot(t)
	lower := []entry{dirEntry("a/", 0o755, 0), dirEntry("a/b/", 0o755, 0), fileEntry("a/b/f", "x", 0o644, 0)}
	for _, name := range []string{"a/b/.wh.", "a/b/.wh..", "a/b/.wh..."} {
		t.Run(name, func(t *testing.T) {
			dir, err := applyLayers(t, lower, []entry{fileEntry(name, "", 0o644, 0)})
			if err == nil {
				t.Error("the whiteout was applied")
			}
			if _, err := os.Lstat(filepath.Join(dir, "a/b/f")); err != nil {
				t.Errorf("a/b/f is gone: %v", err)
			}
		})
	}
}

// victim is a directory outside the command's own, with one file; untouched reports whether it
// still holds exactly that file with its mode and the directory its own.
func victim(t *testing.T) (string, func() bool) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "victim")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hostfile"), []byte("the host's"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, func() bool {
		after, err := os.Lstat(dir)
		names, rerr := os.ReadDir(dir)
		content, ferr := os.ReadFile(filepath.Join(dir, "hostfile"))
		return err == nil && rerr == nil && ferr == nil && len(names) == 1 && string(content) == "the host's" &&
			after.Mode() == before.Mode() &&
			after.Sys().(*syscall.Stat_t).Uid == before.Sys().(*syscall.Stat_t).Uid &&
			after.Sys().(*syscall.Stat_t).Gid == before.Sys().(*syscall.Stat_t).Gid
	}
}

// sharedTmp makes TMPDIR a world-writable directory without the sticky bit, where any user may
// rename the command's entries.
func sharedTmp(t *testing.T) string {
	t.Helper()
	tmp := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(tmp, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tmp, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	return tmp
}

// Another user renames the command's directory while the archive is read and puts a symbolic link
// to a directory of theirs in its place: every write stays in the directory the command created and
// holds open, the value is the fixed one, and the other directory is left as it was.
func TestImageRootfsKeepsToItsDirectory(t *testing.T) {
	needRoot(t)
	archive, digest := imageArchive(t, fixtureLayers(), nil)
	image, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	tmp := sharedTmp(t)
	outside, untouched := victim(t)
	pipe := filepath.Join(t.TempDir(), "image.pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	type result struct {
		sum []byte
		err error
	}
	done := make(chan result, 1)
	go func() { sum, err := MeasureImage(pipe, digest); done <- result{sum, err} }()

	var w *os.File
	for deadline := time.Now().Add(10 * time.Second); w == nil; {
		f, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		switch {
		case err == nil:
			w = f
		case !errors.Is(err, syscall.ENXIO): // ENXIO: the command has not opened it yet
			t.Fatal(err)
		case time.Now().After(deadline):
			t.Fatal("the command never opened the archive")
		default:
			select {
			case r := <-done:
				t.Fatalf("the command ended before reading the archive: %v", r.err)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	entries, err := os.ReadDir(tmp)
	if err != nil || len(entries) != 1 {
		t.Fatalf("TMPDIR holds %v (%v), want the command's one directory", entries, err)
	}
	name := filepath.Join(tmp, entries[0].Name())
	stolen := filepath.Join(tmp, "stolen")
	if err := os.Rename(name, stolen); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, name); err != nil {
		t.Fatal(err)
	}
	_ = w.Fd() // blocking writes
	if _, err := w.Write(image); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := hex.EncodeToString(r.sum); got != fixtureRootfs {
		t.Errorf("rootfs = %s, want the fixed %s", got, fixtureRootfs)
	}
	if !untouched() {
		t.Error("the directory the link names was changed")
	}
	if left, err := os.ReadDir(stolen); err != nil || len(left) != 0 {
		t.Errorf("the command's own directory, renamed, holds %v (%v), want it emptied", left, err)
	}
	if fi, err := os.Lstat(name); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link put in its place was removed or replaced: %v %v", fi, err)
	}
}

// The command's directory is renamed between its creation and its opening, and its name given to a
// symbolic link or to another directory: the command refuses before reading the archive and leaves
// both where they are.
func TestImageRootfsRefusesARenamedDirectory(t *testing.T) {
	archive, digest := imageArchive(t, fixtureLayers(), nil)
	for name, replace := range map[string]func(t *testing.T, path, outside string){
		"a symbolic link": func(t *testing.T, path, outside string) {
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
		},
		"another directory": func(t *testing.T, path, _ string) {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "theirs"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			tmp := sharedTmp(t)
			outside, untouched := victim(t)
			created := ""
			afterCreate = func(path string) {
				created = path
				if err := os.Rename(path, filepath.Join(tmp, "stolen")); err != nil {
					t.Fatal(err)
				}
				replace(t, path, outside)
			}
			defer func() { afterCreate = func(string) {} }()
			if _, err := MeasureImage(archive, digest); err == nil || !strings.Contains(err.Error(), "created") {
				t.Errorf("err = %v, want a refusal of the directory", err)
			}
			if !untouched() {
				t.Error("the directory the link names was changed")
			}
			entries, err := os.ReadDir(tmp)
			if err != nil || len(entries) != 2 {
				t.Errorf("TMPDIR holds %v (%v), want the renamed directory and its replacement", entries, err)
			}
			if _, err := os.Lstat(created); err != nil {
				t.Errorf("the replacement was removed: %v", err)
			}
			if name == "another directory" {
				if _, err := os.Lstat(filepath.Join(created, "theirs")); err != nil {
					t.Errorf("the other directory's file was removed: %v", err)
				}
			}
		})
	}
}

// Without a usable /proc the command fails before it writes anything, says that it needs /proc, and
// removes the directory it created.
func TestImageRootfsWithoutProc(t *testing.T) {
	archive, digest := imageArchive(t, fixtureLayers(), nil)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	old := procSelfFD
	procSelfFD = filepath.Join(t.TempDir(), "no-proc")
	defer func() { procSelfFD = old }()
	if _, err := MeasureImage(archive, digest); err == nil || !strings.Contains(err.Error(), "/proc") {
		t.Errorf("err = %v, want one that names /proc", err)
	}
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
		t.Errorf("TMPDIR holds %v (%v), want it empty", entries, err)
	}
}

// Each refusal of ownPrivateDir is reached by a directory that only it catches: one of another
// owner or with access for others (empty, at its name), one that is not empty (the running user's,
// 0700, at its name), and one that the name no longer names (the running user's, 0700, empty).
func TestImageRootfsPrivateDirRefusesEachOnItsOwn(t *testing.T) {
	private := func(t *testing.T) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "private")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for name, c := range map[string]struct {
		root bool
		make func(t *testing.T) (opened, named string)
		want string
	}{
		"its own, empty, at its name": {make: func(t *testing.T) (string, string) { d := private(t); return d, d }},
		"access for others": {make: func(t *testing.T) (string, string) {
			d := private(t)
			if err := os.Chmod(d, 0o750); err != nil {
				t.Fatal(err)
			}
			return d, d
		}, want: "is not the private directory"},
		"another owner": {root: true, make: func(t *testing.T) (string, string) {
			d := private(t)
			if err := os.Chown(d, 65534, 65534); err != nil {
				t.Fatal(err)
			}
			return d, d
		}, want: "is not the private directory"},
		"not empty": {make: func(t *testing.T) (string, string) {
			d := private(t)
			if err := os.WriteFile(filepath.Join(d, "theirs"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return d, d
		}, want: "is not the empty directory"},
		"not the one its name names": {make: func(t *testing.T) (string, string) { return private(t), private(t) },
			want: "no longer names"},
	} {
		t.Run(name, func(t *testing.T) {
			if c.root {
				needRoot(t)
			}
			opened, named := c.make(t)
			d, err := os.Open(opened)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			_, err = ownPrivateDir(d, named)
			switch {
			case c.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// The limit MeasureImage documents: a directory with the properties it checks (the running user's,
// 0700, empty) swapped in at the name before the open is used, emptied and removed; the one it
// created is left, empty. The value is still the image's.
func TestImageRootfsUsesALikeDirectory(t *testing.T) {
	needRoot(t)
	archive, digest := imageArchive(t, fixtureLayers(), nil)
	tmp := sharedTmp(t)
	original := filepath.Join(tmp, "original")
	created := ""
	afterCreate = func(path string) {
		created = path
		if err := os.Rename(path, original); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { afterCreate = func(string) {} }()
	sum, err := MeasureImage(archive, digest)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(sum); got != fixtureRootfs {
		t.Errorf("rootfs = %s, want the fixed %s", got, fixtureRootfs)
	}
	if _, err := os.Lstat(created); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the swapped-in directory was not removed: %v", err)
	}
	if left, err := os.ReadDir(original); err != nil || len(left) != 0 {
		t.Errorf("the created directory holds %v (%v), want it left, empty", left, err)
	}
}
