package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The repository .gitignore keeps config, key, ticket,
// binary, archive, log and capture names out of version
// control under plain, suffix-copy, trailing-dot,
// trailing-space, alternate-data-stream and log-test
// spellings, while checked-in examples and ordinary
// source stay trackable. The matrix is judged by git
// itself, since the pattern language is git's.
func TestGitignoreMatrix(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Skip("test file location unavailable")
	}
	root := filepath.Dir(filepath.Dir(file))
	if _, err := os.Stat(filepath.Join(root,
		".gitignore")); err != nil {
		t.Skip("repository .gitignore not present")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}

	exts := strings.Fields(`yaml yml toml ini cfg conf
		config properties xml key pem p12 pfx der p8 asc
		gpg pgp keystore jks kdbx ovpn tmp temp bak orig
		old save backup bkp rej swp swo swx zip tar tgz
		gz bz2 tbz2 xz txz zst lz4 lzma 7z rar cab jar
		war iso dmg br Z tbz tlz arj ace lzh sit deb rpm
		msi pkg apk aab appimage snap flatpak zipx exe
		dll so dylib test o a obj lib pdb out prof pprof
		pyc log pcap pcapng cap har trace etl dmp mdmp
		hprof core json env`)
	suffixes := []string{"", ".copy", "-1", "_2", "2",
		".", "..", "...", " ", "  ", ". ", " .",
		":stream", " :stream", ".:stream", "..:stream",
		".log_test.go"}
	var mustIgnore []string
	for _, ext := range exts {
		for _, suffix := range suffixes {
			mustIgnore = append(mustIgnore,
				"file."+ext+suffix)
		}
	}
	exact := []string{"specter-server", "specter-client",
		"credentials", "key", "env", "core", "a.out",
		"thumbs.db", "desktop.ini", ".DS_Store",
		"secret.txt", "private-key.txt",
		"private_key.txt", "config.txt", "tickets.txt",
		"id_rsa", "id_ed25519"}
	for _, base := range exact {
		for _, suffix := range []string{"", ".", "..",
			"...", "....", " ", "  ", ". ", " .",
			":stream", " :stream", ".:stream",
			"..:stream", ".log_test.go"} {
			mustIgnore = append(mustIgnore, base+suffix)
		}
	}
	anchored := []string{"specter", "main",
		"server/server", "server/main",
		"client-go/client-go", "client-go/main"}
	for _, base := range anchored {
		for _, suffix := range []string{"", ".", "..",
			"...", " ", "  ", ". ", " .", ":stream",
			" :stream", ".:stream", ".log_test.go"} {
			mustIgnore = append(mustIgnore, base+suffix)
		}
	}
	mustIgnore = append(mustIgnore,
		"env.example.log_test.go", "env.example",
		"foo/env.example", "config.example.json",
		"foo/config.example.json",
		"specter-linux.log_test.go",
		"specter-linux-amd64.log_test.go",
		"specter-linux_amd64.log_test.go",
		"specter-linuxamd64.log_test.go",
		"specter-server_amd64.log_test.go",
		"specter-client_amd64.log_test.go",
		"specter_linux.log_test.go",
		"specter_linux_amd64.log_test.go",
		"session.log_2.log_test.go",
		"session.log-2.log_test.go",
		"session.log.2.log_test.go",
		"session.log2.log_test.go",
		".env.log_test.go", "archive.zip.log_test.go",
		"capture.pcap.log_test.go",
		"specter-server.log_test.go",
		"config.json.log_test.go",
		"coverage.out.log_test.go",
		"coverage.log_test.go",
		".config-foo.log_test.go", "foo~.log_test.go",
		".#foo.log_test.go", "#foo#.log_test.go",
		"#foo#", "foo.dSYM/bar", "foo.dSYM.log_test.go",
		"__pycache__/x.pyc", "file.Z.log_test.go",
		"file.z.log_test.go", "capture.pcap:stream")
	mustTrack := []string{"README.md",
		"server/env.example",
		"client/config.example.json", "foo_test.go",
		"session.log_test.go", "server.log_test.go",
		"main.go", "server/main.go", "client-go/main.go",
		"specter-server.service", "docs/SPEC.md",
		"main.init.go", "app.conflict.md", "notes.txt",
		"client/client.py"}

	check := func(names []string) map[string]bool {
		var in bytes.Buffer
		for _, name := range names {
			in.WriteString(name)
			in.WriteByte(0)
		}
		cmd := exec.Command("git", "-C", root,
			"check-ignore", "-z", "--stdin")
		cmd.Stdin = &in
		out, err := cmd.Output()
		if err != nil {
			// check-ignore exits 1 when nothing is
			// ignored; that is a verdict, not a
			// failure to run.
			if exit, ok := err.(*exec.ExitError); !ok ||
				exit.ExitCode() != 1 {
				t.Fatalf("git check-ignore: %v", err)
			}
		}
		ignored := map[string]bool{}
		for _, name := range strings.Split(
			string(out), "\x00") {
			if name != "" {
				ignored[name] = true
			}
		}
		return ignored
	}
	ignored := check(mustIgnore)
	for _, name := range mustIgnore {
		if !ignored[name] {
			t.Errorf("%q is trackable, want ignored",
				name)
		}
	}
	ignored = check(mustTrack)
	for _, name := range mustTrack {
		if ignored[name] {
			t.Errorf("%q is ignored, want trackable",
				name)
		}
	}
}
