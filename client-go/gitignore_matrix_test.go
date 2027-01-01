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
		hprof core json env db sqlite sqlite3 plist ppk
		cnf tfstate tfvars dat bin dump hcl reg vmdk
		qcow2 vhd vhdx ova ovf img kdb keytab jceks
		pkcs12 age keychain mobileprovision mdb accdb
		ldb wal journal ear nupkg whl gem msix appx
		sql rdb enc jwk encrypted cipher crt cer cert
		p7b pkcs7 rdp salt seed mnemonic vault history
		p7 p7c p7m p7r p7s pkcs8 pkcs keyring keyrings
		tfplan envrc sst dbtmp leveldb session hist
		service socket timer mount target path desktop
		doc docx docm xls xlsx xlsm ppt pptx pptm odt
		ods odp rtf csv pdf hjson props settings`)
	suffixes := []string{"", ".copy", "-1", "_2", "2",
		".", "..", "...", " ", "  ", ". ", " .",
		":stream", " :stream", ".:stream", "..:stream",
		".log_test.go"}
	var mustIgnore []string
	for _, ext := range exts {
		for _, suffix := range suffixes {
			mustIgnore = append(mustIgnore,
				"file."+ext+suffix,
				// The same suffix copy under a
				// following log-test segment: the
				// combined spelling is still the
				// secret-bearing contents, not test
				// source.
				"file."+ext+suffix+".log_test.go")
		}
	}
	exact := []string{"specter-server", "specter-client",
		"credentials", "key", "env", "core", "a.out",
		"thumbs.db", "desktop.ini", ".DS_Store",
		"secret.txt", "private-key.txt",
		"private_key.txt", "config.txt", "tickets.txt",
		"id_rsa", "id_ed25519", "auth.txt", "netrc",
		".netrc", "_netrc", "hgrc", ".hgrc", "direnv",
		".direnv", ".envrc", "pgpass", ".pgpass", "npmrc", ".npmrc",
		"dockercfg", ".dockercfg", "pypirc", ".pypirc",
		".git-credentials", "git-credentials",
		"privatekey", "specter_tickets",
		"specter_ticket", "service-account",
		"service_account", "serviceaccount",
		"kubeconfig", "kube-config", "privkey",
		"priv-key", "shadow", "gshadow", "cookie",
		"cookies", "ssh_key", "ssh-key", "sshkey",
		"specter-config", "foo-config", "specter_config",
		"specterconfig", "aws-credentials",
		"aws_credentials", "gcp-credentials",
		"preshared-key", "preshared_key", "presharedkey",
		"pre-shared-key", "shared-key", "signing-key",
		"seed", "seed-phrase", "mnemonic",
		"recovery-phrase", "backup-codes", "vault",
		"wallet", "bearer", "htpasswd", "passwd",
		"history", ".bash_history", ".zsh_history",
		"shell-history", "specter-history", "totp",
		"jwt", "oauth", "truststore", "keypair",
		"current", "lock", "manifest", "log", "hist",
		"run.sh", "run.ps1", "run.bat", "run.cmd",
		"start.sh", "start.ps1", "start.bat",
		"start.cmd"}
	// The same names with a copy suffix after the
	// log-test segment, in the opposite order: a
	// trailing suffix does not turn the secret-bearing
	// contents back into test source either.
	trailing := []string{".bak", "2", ".", " ",
		":stream", ".copy"}
	for _, base := range exact {
		for _, suffix := range suffixes {
			mustIgnore = append(mustIgnore, base+suffix,
				base+suffix+".log_test.go")
		}
		for _, suffix := range trailing {
			mustIgnore = append(mustIgnore,
				base+".log_test.go"+suffix)
		}
		mustIgnore = append(mustIgnore, base+"....")
	}
	anchored := []string{"specter", "main",
		"server/server", "server/main",
		"client-go/client-go", "client-go/main"}
	for _, base := range anchored {
		for _, suffix := range suffixes {
			mustIgnore = append(mustIgnore, base+suffix,
				base+suffix+".log_test.go")
		}
		for _, suffix := range trailing {
			mustIgnore = append(mustIgnore,
				base+".log_test.go"+suffix)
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
		"file.z.log_test.go", "capture.pcap:stream",
		"archive.zip2.log_test.go",
		"config.yaml2.log_test.go",
		"capture.pcap2.log_test.go",
		"file.key2.log_test.go",
		"credentials .log_test.go",
		"key:stream.log_test.go",
		"specter..log_test.go",
		"env-backup", "env2", "credentials2", "key2",
		"specter-server2",
		// Bare config and ticket names, their copy,
		// digit, hash and log-test spellings, the
		// singular ticket cache name, and binary
		// names carrying only an architecture or a
		// further operating system.
		"config", "ticket", "tickets",
		"config copy", "ticket copy", "tickets copy",
		"config - Copy", "Copy of config",
		"ticket (copy)", "config.copy", "ticket.copy",
		"config2", "ticket2", "config-1", "ticket_2",
		"config.", "ticket ", "config:stream",
		"ticket:stream", "ticket.txt",
		"specter-ticket", "specter-ticket copy",
		"ticket-deadbeef", "ticket_deadbeef",
		"ticket.deadbeef", "tickets-deadbeef.txt",
		"specter-ticket-deadbeef", "deadbeef.ticket",
		"ticket-0123456789abcdef",
		"config-0123456789abcdef",
		"ticket.sha256", "tickets.sha256",
		"specter-amd64", "specter-arm64",
		"specter-x86_64", "specter-x64",
		"specter_arm", "specter-aarch64",
		"specter-mips", "specter-riscv64",
		"specter-ppc64le", "specter-s390x",
		"specter-loong64", "specter-wasm",
		"specter-android", "specter-ios",
		"specter-plan9", "specter-solaris",
		"specter_freebsd", "specter_openbsd",
		"specter_netbsd",
		"ticket.log_test.go", "tickets.log_test.go",
		"config.log_test.go",
		"specter-ticket.log_test.go",
		"specter-amd64.log_test.go",
		"config copy.log_test.go",
		"ticket copy.log_test.go",
		"Copy of ticket.log_test.go",
		"ticket-deadbeef.log_test.go",
		"CONFIG", "TICKET", "Specter-AMD64",
		"Ticket Copy", ".ssh/id_ed25519", ".gnupg/x",
		".aws/credentials", ".kube/config", "ssh/id",
		"ENV~1", "CREDEN~1", "SPECTE~1", "CONFIG~1",
		"ENV~2", "CREDEN~2", "SPECTE~2", "CONFIG~2",
		"SECRET~2", "TICKET~2",
		// Singular secret-bearing names and pass.txt
		// with copy spellings.
		"credential", "credential2", "credential.txt",
		"credential.bak", "credential.copy",
		"credential.", "credential ", "credential:stream",
		"credential.log_test.go",
		"private", "private2", "private.txt",
		"private.bak", "private.copy", "private.",
		"private ", "private:stream",
		"private.log_test.go",
		"keys", "keys2", "keys.txt", "keys.bak",
		"keys.copy", "keys.", "keys ", "keys:stream",
		"keys.log_test.go",
		"auth", "auth2", "auth.bak", "auth.copy",
		"auth.", "auth ", "auth:stream",
		"auth.log_test.go",
		"pass.txt", "pass.txt.bak", "pass.txt2",
		// Credential-store and concatenated
		// private-key spellings, the underscore
		// ticket-cache name, and the markdown and
		// copy forms of the pass, config and
		// ticket names.
		".GIT-CREDENTIALS", "Git-Credentials.txt",
		"git_credentials", ".git_credentials",
		"gitcredentials", ".gitcredentials",
		"git-credential", "Copy of git-credentials",
		"Copy of .git-credentials.txt",
		"PRIVATEKEY", "PrivateKey.txt",
		"privatekey.md", "privatekey.copy",
		"privatekey copy", "Copy of privatekey",
		"Copy of privatekey.txt",
		"SPECTER_TICKETS", "specter_tickets.txt",
		"specter_tickets.md", "specter_ticket copy",
		"Copy of specter_tickets",
		"pass.md", "pass.md.bak", "pass.md2",
		"pass.copy", "pass copy", "pass - Copy",
		"pass (copy)", "Copy of pass",
		"Copy of pass.txt", "Copy of pass.md",
		"pass.md.log_test.go", "pass copy.log_test.go",
		"config.md", "config.md.bak",
		"config.md.log_test.go",
		"ticket.md", "tickets.md",
		"ticket.md.log_test.go",
		"tickets.md2", "CONFIG.MD", "Ticket.Md",
		// Service-account, kubeconfig, privkey,
		// shadow, cookie and ssh-key families and
		// credential-bearing Dockerfile variants.
		"SERVIC~1", "KUBCON~1",
		"Dockerfile.credentials", "Dockerfile.private",
		"Dockerfile.auth", "Dockerfile.auth.txt",
		"Dockerfile-credentials", "Dockerfile_credentials",
		"credentials.Dockerfile", "private.Dockerfile",
		"auth.Dockerfile", "Dockerfile.secret",
		"Dockerfile.env", "Dockerfile.kubeconfig",
		"Dockerfile.cookie", "Dockerfile.shadow",
		"Dockerfile.privkey", "Dockerfile.ssh_key",
		"Dockerfile.service-account",
		"gcp-service-account.json", "cookie-jar.txt",
		"netscape-cookies.txt", "server-privkey.pem",
		".kubeconfig",
		// Separator-led config and credentials names,
		// preshared keys, seed and mnemonic files,
		// vault and wallet files, histories, and
		// encrypted or key-set extensions.
		"specter-config.txt", "specter-config.md",
		"my-config.txt", "prod_config", "app.config",
		"aws-credentials.txt", "aws-credentials.csv",
		"preshared-key.txt", "seed.txt", "seed.md",
		"mnemonic.txt", "mnemonic.md", "vault.txt",
		"vault.md", "file.enc", "file.jwk",
		"key.jwk", "secret.enc", "backup.enc",
		".python_history", ".node_repl_history",
		".psql_history", ".mysql_history",
		".rediscli_history", ".irb_history",
		".lesshst", ".wget-hsts", ".histfile",
		"history.txt", "history.md", "wallet.txt",
		"bearer.txt", "otp.txt", "totp.txt",
		"backup-codes.txt", "recovery-phrase.txt",
		"Dockerfile.vault", "Dockerfile.seed",
		"Dockerfile.config", "SPECTER-CONFIG",
		"AWS-Credentials", "Seed.Txt", "VAULT",
		"Copy of specter-config", "seed copy",
		"vault copy", "history copy",
		"specter-v4.1.0-linux-amd64",
		"specter_v4.1.0_linux_amd64",
		"SPECTER-V4.1.0-LINUX-AMD64",
		"specter-v4.1.0-linux-amd64.copy",
		"specter-v4.1.0-linux-amd64.log_test.go",
		"specter_server_linux_amd64",
		"specter_client_linux_amd64",
		"MANIFEST-000001",
		"manifest-000001.log_test.go",
		".bash_sessions/x", ".zsh_sessions/x",
		"coverage", "coverage.html", "coverage.txt",
		"coverage.copy",
		// Extensionless secret-bearing compound names
		// and their separator, concatenated, copy, and
		// log-test spellings.
		"config-backup", "config_backup", "config backup",
		"configbackup", "config-backup.txt",
		"config-backup.copy", "config-backup2",
		"config-backup.", "config-backup ",
		"config-backup:stream", "Copy of config-backup",
		"config-backup.log_test.go", "CONFIG-BACKUP",
		"my-config-backup", "prod_config_backup",
		"ticket-cache", "ticket_cache", "ticket cache",
		"ticketcache", "tickets-cache", "tickets_cache",
		"ticketscache", "ticket-cache.txt",
		"ticket-cache.copy", "ticket-cache2",
		"ticket-cache.", "ticket-cache ",
		"ticket-cache:stream", "Copy of ticket-cache",
		"ticket-cache.log_test.go", "TICKET-CACHE",
		"specter-ticket-cache",
		"keyfile", "key-file", "key_file", "key file",
		"keyfile.txt", "keyfile.copy", "keyfile2",
		"keyfile.", "keyfile ", "keyfile:stream",
		"Copy of keyfile", "keyfile.log_test.go",
		"KEYFILE", "my-keyfile",
		"passphrase", "pass-phrase", "pass_phrase",
		"pass phrase", "passphrase.txt",
		"passphrase.copy", "passphrase2",
		"passphrase.", "passphrase ",
		"passphrase:stream", "Copy of passphrase",
		"passphrase.log_test.go", "PASSPHRASE",
		"masterkey", "master-key", "master_key",
		"master key", "masterkey.txt", "masterkey.copy",
		"masterkey2", "masterkey.", "masterkey ",
		"masterkey:stream", "Copy of masterkey",
		"masterkey.log_test.go", "MASTERKEY",
		"master-key.log_test.go",
		// Systemd drop-in directories and everything
		// under them, with or without a .conf suffix,
		// in any letter case.
		"specter-server.service.d/override",
		"specter-server.service.d/override.conf",
		"foo.socket.d/override",
		"foo.timer.d/override.conf",
		"foo.mount.d/override",
		"foo.target.d/override",
		"foo.path.d/override",
		"FOO.SERVICE.D/OVERRIDE",
		"foo.service.d/override.log_test.go",
		"etc/systemd/system/foo.service.d/x",
		".hg/hgrc", ".hg/store/data")
	mustTrack := []string{"README.md",
		"server/env.example",
		"client/config.example.json", "foo_test.go",
		"session.log_test.go", "server.log_test.go",
		"main.go", "server/main.go", "client-go/main.go",
		"specter-server.service", "docs/SPEC.md",
		"main.init.go", "app.conflict.md", "notes.txt",
		"client/client.py", "main_test.go",
		"server/main_test.go", "client-go/main_test.go",
		"main-foo.go", "specter-foo.go",
		"config_test.go", "ticket_test.go",
		"tickets_test.go", "config-foo.go",
		"ticket-foo.go", "config.go", "ticket.go",
		"database.md", "registry.go",
		"secret_test.go", "token_test.go",
		"password_test.go", "credential_test.go",
		"credentials_test.go", "auth_test.go",
		"auth.go", "private.go", "keys.go",
		"pass.go", "privatekey.go",
		"privatekey_test.go", "git-credentials.go",
		"git-credentials_test.go", "Dockerfile",
		"Dockerfile.dev", "Dockerfile.prod",
		"Dockerfile.local", "Dockerfile.author",
		"service-account.go", "service_account.go",
		"serviceaccount.go", "kubeconfig.go",
		"kube-config.go", "kube_config.go",
		"privkey.go", "priv-key.go", "priv_key.go",
		"shadow.go", "gshadow.go", "cookie.go",
		"cookies.go", "ssh_key.go", "ssh-key.go",
		"sshkey.go", "ssh_keys.go",
		"service-account_test.go", "kubeconfig_test.go",
		"privkey_test.go", "shadow_test.go",
		"cookie_test.go", "cookies_test.go",
		"ssh_key_test.go",
		"specter-config.go", "specter-config_test.go",
		"client-config.go", "server-config.go",
		"specterconfig.go", "aws-credentials.go",
		"preshared-key.go", "preshared-key_test.go",
		"shared-key.go", "signing-key.go",
		"seed.go", "seed_test.go", "seed-phrase.go",
		"mnemonic.go", "mnemonic_test.go",
		"vault.go", "vault_test.go",
		"wallet.go", "wallet_test.go",
		"bearer.go", "history.go", "history_test.go",
		"htpasswd.go", "passwd.go", "totp.go",
		"jwt.go", "oauth.go", "truststore.go",
		"keypair.go", "recovery-phrase.go",
		"backup-codes.go", "coverage.go",
		"coverage_test.go", "coverage.md", "envrc.go",
		"envrc_test.go", "current.go", "current_test.go",
		"current.md", "lock.go", "lock_test.go",
		"manifest.go", "manifest.md", "log.go",
		"log_test.go", "hist.go", "hist_test.go",
		"keyring.go", "tfplan.go", "session.go",
		"config-backup.go", "config-backup_test.go",
		"config_backup.go", "configbackup.go",
		"configbackup_test.go",
		"ticket-cache.go", "ticket-cache_test.go",
		"ticket_cache.go", "ticketcache.go",
		"tickets-cache.go", "tickets_cache.go",
		"ticketscache.go",
		"keyfile.go", "keyfile_test.go",
		"key-file.go", "key_file.go",
		"passphrase.go", "passphrase_test.go",
		"pass-phrase.go", "pass_phrase.go",
		"masterkey.go", "masterkey_test.go",
		"master-key.go", "master-key_test.go",
		"master_key.go", "master_key_test.go",
		"service.go", "socket.go", "timer.go",
		"mount.go", "target.go", "path.go",
		"path_test.go", "desktop.go", "csv.go",
		"pdf.go", "doc.go", "run.go", "start.go",
		"launcher.go", "unit.go"}

	check := func(names []string) map[string]bool {
		var in bytes.Buffer
		for _, name := range names {
			in.WriteString(name)
			in.WriteByte(0)
		}
		// --no-index judges the patterns alone: a
		// tracked example or source file must stay
		// trackable by pattern, not only by already
		// being in the index.
		cmd := exec.Command("git", "-C", root,
			"check-ignore", "--no-index", "-z", "--stdin")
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
