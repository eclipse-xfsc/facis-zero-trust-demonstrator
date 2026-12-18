package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// didWebScript is the check of a release's images from its did:web document
// (docs/evidences/release-images-did-web-2026-12-17).
const didWebScript = "docs/evidences/release-images-did-web-2026-12-17/verify.sh"

// didWebRun is the script's run over a release made for the test, its network and its Go programs
// replaced on PATH: what each answers is the case's, and everything else is the script's own.
type didWebRun struct{ dir string }

// sh runs a command in dir and returns its standard output. Git's own variables stay out: a hook that runs
// the tests sets GIT_DIR, and the commit made here would land in the repository of the hook.
func sh(t *testing.T, dir, command string) string {
	t.Helper()
	cmd := exec.Command("bash", "-euo", "pipefail", "-c", command)
	cmd.Dir = dir
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "GIT_") })
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v: %s", command, err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// write creates an executable file.
func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil { //nolint:gosec // the test's own stand-ins
		t.Fatal(err)
	}
}

func newDIDWebRun(t *testing.T) *didWebRun {
	t.Helper()
	for _, tool := range []string{"bash", "curl", "git", "jq", "openssl", "tar", "xxd"} {
		if _, err := exec.LookPath(tool); err != nil && os.Getenv("CI") == "" {
			t.Skipf("the script needs %s", tool)
		}
	}
	if v, _ := exec.Command("bash", "-c", "echo $BASH_VERSION").Output(); !regexp.MustCompile(`^([4-9]|[1-9][0-9])\.`).Match(v) && os.Getenv("CI") == "" {
		t.Skipf("the script needs bash 4, this is %s", v)
	}
	if v, _ := exec.Command("openssl", "version").Output(); !regexp.MustCompile(`^OpenSSL [3-9]`).Match(v) && os.Getenv("CI") == "" {
		t.Skipf("the script needs OpenSSL 3, this is %s", v)
	}
	script, err := os.ReadFile(filepath.Join("..", "..", didWebScript))
	if err != nil {
		t.Fatal(err)
	}
	r := &didWebRun{dir: t.TempDir()}
	repo, files := filepath.Join(r.dir, "repo"), filepath.Join(r.dir, "files")
	write(t, filepath.Join(repo, didWebScript), string(script))
	write(t, filepath.Join(repo, "cmd/imageverify/main.go"), "package main\n")
	sh(t, repo, "git init -q . && git add -A -f && git -c user.name=t -c user.email=t@t.test -c commit.gpgsign=false commit -qm t")

	// The release: a key, its did.json as cmd/didweb writes it, one image signed with it and the manifest.
	write(t, filepath.Join(files, "x"), "")
	sh(t, files, "openssl ecparam -name prime256v1 -genkey -noout -out release.key && openssl pkey -in release.key -pubout -out release.pub")
	didweb, err := filepath.Abs("../didweb")
	if err != nil {
		t.Fatal(err)
	}
	sh(t, filepath.Dir(filepath.Dir(didweb)), "go run ./cmd/didweb -did release.test/keys -key '"+files+"/release.pub' > '"+files+"/did.json'")
	digest := "sha256:" + strings.Repeat("a", 64)
	sh(t, files, `printf '%s' '{"critical":{"type":"cosign container image signature","image":{"docker-manifest-digest":"`+digest+`"},"identity":{"docker-reference":"ghcr.io/org/app"}}}' > payload
		openssl dgst -sha256 -sign release.key payload | openssl base64 -A > payload.sig
		jq -n --arg d "sha256:$(openssl dgst -sha256 -r payload | cut -d' ' -f1)" --arg s "$(cat payload.sig)" '{layers: [{mediaType: "application/vnd.dev.cosign.simplesigning.v1+json", digest: $d, annotations: {"dev.cosignproject.cosign/signature": $s}}]}' > signature-manifest
		jq -n --arg s "$(openssl dgst -sha256 -r did.json | cut -d' ' -f1)" '{tag: "v0", trustAnchor: "did:web:release.test:keys", assets: [{name: "did.json", sha256: $s}], images: [{repository: "ghcr.io/org/app", digest: "`+digest+`"}]}' > manifest.json
		openssl dgst -sha256 -sign release.key manifest.json | openssl base64 -A > manifest.sig`)

	// curl: the DID's document, the signature's manifest and its payload; the file `registry` changes the
	// answer of the registry. go: cmd/didweb's own answer, and an imageverify that says what it must.
	write(t, filepath.Join(r.dir, "bin/curl"), `#!/usr/bin/env bash
files="$(cd "$(dirname "$0")" && pwd)/../files"
url=${*: -1} out="" headers=""
while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift ;; -D) headers=$2; shift ;; esac; shift; done
give() { if [ -n "$out" ]; then cp "$files/$1" "$out"; printf 200; else cat "$files/$1"; fi; exit 0; }
case $url in https://release.test/keys/did.json) give did.json ;; esac
[ ! -f "$files/registry" ] || . "$files/registry"
case $url in
  */manifests/*) give signature-manifest ;;
  */blobs/*) give payload ;;
esac
exit 6
`)
	write(t, filepath.Join(r.dir, "bin/go"), `#!/usr/bin/env bash
files="$(cd "$(dirname "$0")" && pwd)/../files"
case $1 in
  run) cat "$files/did.json" ;;
  version) echo "$2: go-test" ;;
  build) printf '#!/usr/bin/env bash\nfiles=%q\n' "$files" > "$5"; cat "$files/imageverify" >> "$5"; chmod +x "$5" ;;
esac
`)
	r.imageverify(t, 1)
	return r
}

// imageverify makes the stand-in refuse the other key with the right words and the given exit status.
func (r *didWebRun) imageverify(t *testing.T, status int) {
	t.Helper()
	write(t, filepath.Join(r.dir, "files/imageverify"), fmt.Sprintf(`key=$2; shift 4
case $key in
  */resolved-key.pub) printf 'verified  %%s\n' "$@" ;;
  *) for i in "$@"; do echo "REFUSED   $i: ${words:-ADM-UNSIGNED}: no valid signature by a trusted key for $i"; done; exit %d ;;
esac
`, status))
}

// registry makes the registry answer a request for pattern with a status and one header.
func (r *didWebRun) registry(t *testing.T, pattern, status, header string) {
	t.Helper()
	encoded := base64.StdEncoding.EncodeToString([]byte("HTTP/2 " + status + "\r\n" + header + "\r\n"))
	write(t, filepath.Join(r.dir, "files/registry"), "case $url in "+pattern+") printf '%s' "+encoded+" | openssl base64 -d -A > \"$headers\"; : > \"$out\"; printf "+status+"; exit 0 ;; esac\n")
}

// run returns all the script printed, its verdict.txt and its exit status.
func (r *didWebRun) run(t *testing.T) (printed, verdict string, status int) {
	t.Helper()
	out := filepath.Join(r.dir, "out")
	cmd := exec.Command("bash", didWebScript, "did:web:release.test:keys", "../files/manifest.json", "../files/manifest.sig", out)
	cmd.Dir = filepath.Join(r.dir, "repo")
	// A home of its own: the user's Git configuration may ignore files the script must see as they are.
	cmd.Env = append(os.Environ(), "HOME="+filepath.Join(r.dir, "files"), "PATH="+filepath.Join(r.dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	all, _ := cmd.CombinedOutput()
	raw, err := os.ReadFile(filepath.Join(out, "verdict.txt"))
	if err != nil {
		t.Fatalf("no verdict: %v: %s", err, all)
	}
	return string(all), strings.TrimSpace(string(raw)), cmd.ProcessState.ExitCode()
}

func TestDIDWebScriptPasses(t *testing.T) {
	r := newDIDWebRun(t)
	printed, verdict, status := r.run(t)
	if status != 0 || strings.Count(verdict, "PASS  ") != 6 || strings.Contains(verdict, "FAIL") {
		t.Fatalf("exit %d: %s\n%s", status, verdict, printed)
	}
}

// A refusal names the registry and the reason. Nothing of an address the registry sent reaches what the
// script prints or its verdict.txt: the address is its sender's text, and may carry a signed query.
func TestDIDWebScriptKeepsAddressesOut(t *testing.T) {
	const issuer, storage = "FAIL  control: ghcr.io names a token issuer that is not itself", "FAIL  control: ghcr.io redirects to another address than one of its storage"
	for name, tc := range map[string]struct{ pattern, status, header, want string }{
		"token issuer elsewhere":       {"*/manifests/*", "401", `www-authenticate: Bearer realm="https://s3cr3t.test/token?sig=s3cr3t",service="s3cr3t",scope="s3cr3t"`, issuer},
		"token issuer with a user":     {"*/manifests/*", "401", `www-authenticate: Bearer realm="https://s3cr3t:s3cr3t@ghcr.io/token",service="s",scope="x"`, issuer},
		"token issuer over http":       {"*/manifests/*", "401", `www-authenticate: Bearer realm="http://ghcr.io/s3cr3t",service="s",scope="x"`, issuer},
		"file elsewhere":               {"*/blobs/*", "307", "location: https://s3cr3t.test/blob?X-Amz-Signature=s3cr3t", storage},
		"file at the storage, a user":  {"*/blobs/*", "307", "location: https://s3cr3t:s3cr3t@pkg-containers.githubusercontent.com/blob", storage},
		"file at the storage, on http": {"*/blobs/*", "307", "location: http://pkg-containers.githubusercontent.com/blob?sig=s3cr3t", storage},
		"file at no readable address":  {"*/blobs/*", "307", "location: s3cr3t", storage},
		"file at a silent storage":     {"*/blobs/*", "307", "location: https://pkg-containers.githubusercontent.com/s3cr3t?sig=s3cr3t", "FAIL  control: the storage of ghcr.io did not answer"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newDIDWebRun(t)
			r.registry(t, tc.pattern, tc.status, tc.header)
			printed, verdict, status := r.run(t)
			lines := strings.Split(verdict, "\n")
			if status != 1 || lines[len(lines)-1] != tc.want {
				t.Errorf("exit %d, verdict %q, want %q", status, lines[len(lines)-1], tc.want)
			}
			if strings.Contains(printed, "s3cr3t") || strings.Contains(verdict, "s3cr3t") {
				t.Errorf("the address received is in the output:\n%s\n%s", printed, verdict)
			}
		})
	}
}

// Nor what a registry gives instead of a token or a manifest: jq's errors quote what it reads.
func TestDIDWebScriptKeepsUnusableAnswersOut(t *testing.T) {
	for what, want := range map[string]string{
		"token":    "FAIL  control: what ghcr.io gives for org/app is not a token",
		"manifest": "FAIL  control: the signature manifest of ghcr.io/org/app@sha256:" + strings.Repeat("a", 64) + " could not be read",
	} {
		r := newDIDWebRun(t)
		answer := "case $url in */manifests/*) give unusable ;; esac\n"
		if what == "token" {
			r.registry(t, "*/manifests/*", "401", `www-authenticate: Bearer realm="https://ghcr.io/token",service="s",scope="x"`)
			answer = "case $url in */token) give unusable ;; esac\n"
		}
		write(t, filepath.Join(r.dir, "files/unusable"), `{"token": "s3cr3t and more", "layers": "s3cr3t"}`)
		registry, _ := os.ReadFile(filepath.Join(r.dir, "files/registry"))
		write(t, filepath.Join(r.dir, "files/registry"), answer+string(registry))
		printed, verdict, status := r.run(t)
		if status != 1 || !strings.HasSuffix(verdict, want) || strings.Contains(printed+verdict, "s3cr3t") {
			t.Errorf("%s: exit %d, want %q and nothing of the answer: %s\n%s", what, status, want, verdict, printed)
		}
	}
}

// Nor what the document holds where the key's kind is named, nor a payload too large to be kept.
func TestDIDWebScriptKeepsTheDocumentOut(t *testing.T) {
	image := "ghcr.io/org/app@sha256:" + strings.Repeat("a", 64)
	for change, want := range map[string]string{
		`jq '.verificationMethod[0].type = "s3cr3t"' did.json`:             "FAIL  key: an assertion key of the document is not a JsonWebKey2020 of did:web:release.test:keys",
		`jq '.verificationMethod[0].controller = "s3cr3t"' did.json`:       "FAIL  key: an assertion key of the document is not a JsonWebKey2020 of did:web:release.test:keys",
		`jq '.verificationMethod[0].publicKeyJwk.kty = "s3cr3t"' did.json`: "FAIL  key: the document's key is not the EC P-256 an image signature is verified with",
		`jq '.verificationMethod[0].publicKeyJwk.crv = "s3cr3t"' did.json`: "FAIL  key: the document's key is not the EC P-256 an image signature is verified with",
		`printf 's3cr3t%.0s' {1..12000}`:                                   "FAIL  control: the payload of " + image + " is not the one its signature manifest names",
		`printf '%s' '{"critical":{"type":"cosign container image signature","image":{"docker-manifest-digest":"` + strings.TrimPrefix(image, "ghcr.io/org/app@") + `"},"identity":{"docker-reference":"ghcr.io/org/app"}},"s3cr3t":"'"$(printf 's3cr3t%.0s' {1..12000})"'"}'`: "FAIL  control: the signed payload of " + image + " is larger than 64 KiB",
	} {
		r := newDIDWebRun(t)
		file := "did.json"
		if strings.HasPrefix(change, "printf") {
			file = "payload"
		}
		sh(t, filepath.Join(r.dir, "files"), change+" > changed && mv changed "+file)
		if strings.Contains(change, "critical") { // signed by the release's key, as its manifest says
			sh(t, filepath.Join(r.dir, "files"), `jq --arg d "sha256:$(openssl dgst -sha256 -r payload | cut -d' ' -f1)" --arg s "$(openssl dgst -sha256 -sign release.key payload | openssl base64 -A)" '.layers[0].digest = $d | .layers[0].annotations["dev.cosignproject.cosign/signature"] = $s' signature-manifest > changed && mv changed signature-manifest`)
		}
		printed, verdict, status := r.run(t)
		lines := strings.Split(verdict, "\n")
		if status != 1 || lines[len(lines)-1] != want || strings.Contains(printed+verdict, "s3cr3t") {
			t.Errorf("%s: exit %d, want %q and nothing received: %s\n%s", change, status, want, verdict, printed)
		}
	}
}

// A layer somebody else added beside the signature, however large, is passed over like any other whose
// signature does not verify.
func TestDIDWebScriptPassesOverALargeStranger(t *testing.T) {
	r := newDIDWebRun(t)
	files := filepath.Join(r.dir, "files")
	sh(t, files, `printf 'x%.0s' {1..70000} > stranger
		d=$(openssl dgst -sha256 -r stranger | cut -d' ' -f1)
		jq --arg d "sha256:$d" '.layers = [.layers[0] + {digest: $d}] + .layers' signature-manifest > changed && mv changed signature-manifest
		printf 'case $url in */blobs/sha256:%s) give stranger ;; esac\n' "$d" > registry`)
	printed, verdict, status := r.run(t)
	if status != 0 || strings.Count(verdict, "PASS  ") != 6 {
		t.Errorf("exit %d: %s\n%s", status, verdict, printed)
	}
}

// The refusal of the other key is imageverify's exit status 1 and its words; the words alone are not it.
func TestDIDWebScriptWantsARefusalsExitStatus(t *testing.T) {
	for _, status := range []int{0, 2, 3} {
		r := newDIDWebRun(t)
		r.imageverify(t, status)
		_, verdict, exit := r.run(t)
		want := fmt.Sprintf("FAIL  control: cmd/imageverify, given the other key, ends with exit status %d, not the 1 of a refusal", status)
		if exit != 1 || !strings.HasSuffix(verdict, want) {
			t.Errorf("imageverify exits %d: exit %d, verdict %q", status, exit, verdict)
		}
	}

	r := newDIDWebRun(t)
	raw, err := os.ReadFile(filepath.Join(r.dir, "files/imageverify"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(r.dir, "files/imageverify"), "words=ADM-UNREACHABLE\n"+string(raw))
	if _, verdict, exit := r.run(t); exit != 1 || !strings.Contains(verdict, "FAIL  control: cmd/imageverify's answer with the other key is not ADM-UNSIGNED") {
		t.Errorf("another refusal than ADM-UNSIGNED: exit %d, verdict %q", exit, verdict)
	}
}
