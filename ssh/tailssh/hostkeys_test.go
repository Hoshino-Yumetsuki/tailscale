// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || (darwin && !ios)

package tailssh

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"tailscale.com/tstest"
)

func TestSSHKeyGen(t *testing.T) {
	dir := t.TempDir()
	keys, err := getTailscaleHostKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Private host keys must be readable by the owner only: 0600, not 0700,
	// which would allow the key directory to be walked into by others.
	for _, typ := range keyTypes {
		fi, err := os.Stat(filepath.Join(dir, "ssh", "ssh_host_"+typ+"_key"))
		if err != nil {
			t.Fatalf("stat host key: %v", err)
		}
		if got := fi.Mode().Perm(); got != 0600 {
			t.Errorf("host key %s mode = %o; want 0600", typ, got)
		}
	}
	got := map[string]bool{}
	for _, k := range keys {
		got[k.PublicKey().Type()] = true
	}
	want := map[string]bool{
		"ssh-rsa":             true,
		"ecdsa-sha2-nistp256": true,
		"ssh-ed25519":         true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keys = %v; want %v", got, want)
	}

	keys2, err := getTailscaleHostKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(keys, keys2) {
		t.Errorf("got different keys on second call")
	}
}

// TestHostKeysStableWhenSystemKeysAppear tests that the host keys don't change
// when OpenSSH creates its host keys after tailssh has already loaded its own.
// Peers only learn this node's keys from Hostinfo, so switching keys mid-run
// broke "tailscale ssh" to the node for everyone.
func TestHostKeysStableWhenSystemKeysAppear(t *testing.T) {
	sysDir := t.TempDir()
	tstest.Replace(t, &testHookSystemHostKeyFile, func(typ string) string {
		return filepath.Join(sysDir, "ssh_host_"+typ+"_key")
	})

	varRoot := t.TempDir()
	advertised, err := getHostKeyPublicStrings(varRoot, t.Logf)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate OpenSSH generating its own keys while tailscaled runs.
	if _, err := getTailscaleHostKeys(sysDir, nil); err != nil {
		t.Fatal(err)
	}
	for _, typ := range keyTypes {
		if err := os.Rename(
			filepath.Join(sysDir, "ssh", "ssh_host_"+typ+"_key"),
			filepath.Join(sysDir, "ssh_host_"+typ+"_key")); err != nil {
			t.Fatal(err)
		}
	}

	served, err := getHostKeys(varRoot, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	var servedStrs []string
	for _, k := range served {
		servedStrs = append(servedStrs, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey()))))
	}
	if !reflect.DeepEqual(servedStrs, advertised) {
		t.Errorf("served host keys changed after system keys appeared:\nadvertised: %q\nserved:     %q", advertised, servedStrs)
	}
}
