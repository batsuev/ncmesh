package ncmesh

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsStorePermissions(t *testing.T) {
	t.Run("DirectoryRepair", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "state")
		child := filepath.Join(root, "shared")
		if err := os.MkdirAll(child, 0700); err != nil {
			t.Fatal(err)
		}
		before := directoryACL(t, child)
		if err := ensureDir(root, ownedDir); err != nil {
			t.Fatal(err)
		}
		if directoryACL(t, child) != before {
			t.Fatal("repairing the parent changed the stored child ACL")
		}
		// Hold the principals, access masks and entry count constant. A real
		// change to the stored inheritance flags must still be detected.
		if err := ensureDir(child, ownedDir); err != nil {
			t.Fatal(err)
		}
		inheritable := directoryACL(t, child)
		attrs, err := privateAttributes(false)
		if err != nil {
			t.Fatal(err)
		}
		acl, _, err := attrs.SecurityDescriptor.DACL()
		if err != nil || acl == nil {
			t.Fatal("missing test ACL")
		}
		if err := windows.SetNamedSecurityInfo(child, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
			t.Fatal(err)
		}
		if directoryACL(t, child).entries == inheritable.entries {
			t.Fatal("failed to detect changed inheritance flags")
		}
	})
	for _, peer := range []string{"Go", "Rust"} {
		t.Run(peer, func(t *testing.T) {
			node := os.Getenv("NCMESH_NODE")
			if peer == "Rust" && node == "" {
				t.Skip("set NCMESH_NODE to a built mesh-node executable")
			}
			open := func(root, shared string) error {
				if peer == "Rust" {
					args := []string{"keygen", "--state-dir", root}
					if shared != "" {
						args = append(args, "--seed-dir", shared)
					}
					return exec.Command(node, args...).Run()
				}
				s, _, err := openStore(root, shared)
				if err != nil {
					return err
				}
				return s.lock.Close()
			}
			t.Run("CreateAndReopen", func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "state")
				shared := t.TempDir()
				before := directoryACL(t, shared)
				for range 2 {
					if err := open(root, shared); err != nil {
						t.Fatal(err)
					}
					checkPrivateStore(t, root, shared)
					if directoryACL(t, shared) != before {
						t.Fatal("external directory permissions changed")
					}
				}
			})
			t.Run("Upgrade", func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "state")
				peers := filepath.Join(root, "peers")
				shared := filepath.Join(root, "shared")
				if err := os.MkdirAll(peers, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(shared, 0700); err != nil {
					t.Fatal(err)
				}
				// Model an old store with inherited permissions. Even a nested
				// external seed directory must keep its original ACL.
				for _, path := range []string{root, peers, shared} {
					control, _, err := storeDACL(t, path).Control()
					if err != nil || control&windows.SE_DACL_PROTECTED != 0 {
						t.Fatal("expected an unprotected directory before upgrade")
					}
				}
				before := directoryACL(t, shared)
				if err := open(root, shared); err != nil {
					t.Fatal(err)
				}
				checkPrivateStore(t, root, shared)
				if directoryACL(t, shared) != before {
					t.Fatal("upgrade changed the stored ACL of the nested seed directory")
				}
			})
			t.Run("RepairOnReopen", func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "state")
				if err := open(root, ""); err != nil {
					t.Fatal(err)
				}
				// Keep protection enabled but add an explicit directory listing grant.
				user, err := windows.GetCurrentProcessToken().GetTokenUser()
				if err != nil {
					t.Fatal(err)
				}
				sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")(A;OICI;FA;;;SY)(A;;0x1;;;BA)")
				if err != nil {
					t.Fatal(err)
				}
				acl, _, err := sd.DACL()
				if err != nil || acl == nil || acl.AceCount != 3 {
					t.Fatal("invalid test ACL")
				}
				for _, path := range []string{root, filepath.Join(root, "peers")} {
					if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
						windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
						t.Fatal(err)
					}
				}
				if err := open(root, ""); err != nil {
					t.Fatal(err)
				}
				checkPrivateStore(t, root, root)
			})
			t.Run("RejectJunction", func(t *testing.T) {
				base := t.TempDir()
				root := filepath.Join(base, "state")
				target := filepath.Join(base, "target")
				for _, dir := range []string{root, target} {
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Fatal(err)
					}
				}
				cmd := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", "state\\peers", "target")
				cmd.Dir = base
				if err := cmd.Run(); err != nil {
					t.Fatal(err)
				}
				before := directoryACL(t, target)
				if err := open(root, ""); err == nil {
					t.Fatal("accepted a junction as the peers directory")
				}
				if directoryACL(t, target) != before {
					t.Fatal("changed the junction target's permissions")
				}
			})
		})
	}
}

// SE_FILE_OBJECT can infer inheritance from the current parent and return
// different flags and order after a parent-only repair. Query the kernel
// object to compare the directory's own control flags and every stored ACE.
type aclSnapshot struct {
	control windows.SECURITY_DESCRIPTOR_CONTROL
	entries string
}

func directoryACL(t *testing.T, path string) aclSnapshot {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		t.Fatal("missing directory ACL")
	}
	var data []byte
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		// Include the full variable-length entry. Keep SID bytes out of logs.
		data = append(data, unsafe.Slice((*byte)(unsafe.Pointer(ace)), ace.Header.AceSize)...)
	}
	return aclSnapshot{control, string(data)}
}

func storeDACL(t *testing.T, path string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd
}

func checkPrivateStore(t *testing.T, root, shared string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root, filepath.Join(root, "peers"), filepath.Join(root, "identity.pub"), filepath.Join(root, ".store.lock"), filepath.Join(shared, ".crypto_seed")} {
		sd := storeDACL(t, path)
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatal("unprotected state ACL")
		}
		acl, _, err := sd.DACL()
		if err != nil || acl == nil || acl.AceCount != 2 {
			t.Fatal("unexpected state ACL")
		}
		var hasUser, hasSystem bool
		for i := uint32(0); i < uint32(acl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err = windows.GetAce(acl, i, &ace); err != nil {
				t.Fatal(err)
			}
			id := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
				t.Fatal("expected explicit allow entries")
			}
			if path == root || path == filepath.Join(root, "peers") {
				const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
				if ace.Header.AceFlags&inherit != inherit {
					t.Fatal("private directory grants must cover new children")
				}
			}
			hasUser = hasUser || id.Equals(user.User.Sid)
			hasSystem = hasSystem || id.IsWellKnown(windows.WinLocalSystemSid)
		}
		if !hasUser || !hasSystem {
			t.Fatal("unexpected principals")
		}
	}
}

func TestWindowsStoreStaleSeedCleanup(t *testing.T) {
	state, shared := t.TempDir(), t.TempDir()
	write := func(name string, age time.Duration) string {
		path := filepath.Join(shared, name)
		if err := os.WriteFile(path, make([]byte, 32), 0600); err != nil {
			t.Fatal(err)
		}
		when := time.Now().Add(-age)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
		return path
	}
	old := write("..crypto_seed.0123456789abcdef.tmp", staleSeedAge()+time.Hour)
	fresh := write("..crypto_seed.fedcba9876543210.tmp", 0)
	foreign := write("..crypto_seed.backup.tmp", staleSeedAge()+time.Hour)
	s, _, err := openStore(state, shared)
	if err != nil {
		t.Fatal(err)
	}
	s.lock.Close()
	exists := func(path string) bool { _, err := os.Lstat(path); return err == nil }
	if exists(old) {
		t.Error("kept a staged seed older than the stale age")
	}
	if !exists(fresh) {
		t.Error("removed a fresh staged seed")
	}
	if !exists(foreign) {
		t.Error("removed a file that is not a staged seed")
	}
}

func TestWindowsStoreRejectsSymlinkedFiles(t *testing.T) {
	for _, peer := range []string{"Go", "Rust"} {
		t.Run(peer, func(t *testing.T) {
			node := os.Getenv("NCMESH_NODE")
			if peer == "Rust" && node == "" {
				t.Skip("set NCMESH_NODE to a built mesh-node executable")
			}
			open := func(root, shared string) error {
				if peer == "Rust" {
					return exec.Command(node, "keygen", "--state-dir", root, "--seed-dir", shared).Run()
				}
				s, _, err := openStore(root, shared)
				if err != nil {
					return err
				}
				return s.lock.Close()
			}
			link := func(t *testing.T, target, path string) {
				t.Helper()
				if err := os.Symlink(target, path); err != nil {
					if os.Getenv("CI") != "" {
						t.Fatal("CI must be able to create file symlinks: ", err)
					}
					t.Skip("cannot create file symlinks (needs Developer Mode or the symlink privilege): ", err)
				}
			}
			t.Run("Seed", func(t *testing.T) {
				root, shared, other := filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
				target := filepath.Join(other, "seed")
				if err := os.WriteFile(target, bytes.Repeat([]byte{9}, 32), 0600); err != nil {
					t.Fatal(err)
				}
				link(t, target, filepath.Join(shared, ".crypto_seed"))
				if err := open(root, shared); err == nil {
					t.Fatal("accepted a symlinked seed file")
				}
				if _, err := os.Stat(filepath.Join(root, "identity.pub")); err == nil {
					t.Fatal("derived an identity from the symlink target")
				}
			})
			t.Run("Lock", func(t *testing.T) {
				root, shared, other := filepath.Join(t.TempDir(), "state"), t.TempDir(), t.TempDir()
				if err := os.MkdirAll(filepath.Join(root, "peers"), 0700); err != nil {
					t.Fatal(err)
				}
				target := filepath.Join(other, "lock")
				if err := os.WriteFile(target, nil, 0600); err != nil {
					t.Fatal(err)
				}
				link(t, target, filepath.Join(root, ".store.lock"))
				if err := open(root, shared); err == nil {
					t.Fatal("accepted a symlinked lock file")
				}
			})
		})
	}
}
