package windows

import (
	"strings"
	"testing"
)

const (
	sidUsers     = "S-1-5-32-545"
	sidSomeone   = "S-1-5-21-1111111111-2222222222-3333333333-1001"
	maskFull     = 0x1f01ff
	maskReadExec = 0x1200a9
	// What BUILTIN\Users inherits on folders made in C:\ProgramData: add file, add
	// subfolder, write extended attributes and attributes.
	maskUsersProgramData = 0x2 | 0x4 | 0x10 | 0x100
)

func allow(sid string, mask uint32, flags uint8) aceInfo {
	return aceInfo{Allow: true, SID: sid, Mask: mask, Flags: flags}
}

// adminDACL is the protected DACL the install step sets.
var adminDACL = []aceInfo{allow(sidSystem, maskFull, 0x3), allow(sidAdministrators, maskFull, 0x3)}

// programDataDACL is what a folder an administrator makes in C:\ProgramData inherits,
// which is what earlier HomeXDR versions left on C:\ProgramData\HomeXDR.
var programDataDACL = []aceInfo{
	allow(sidSystem, maskFull, aceFlagInherited|0x3),
	allow(sidAdministrators, maskFull, aceFlagInherited|0x3),
	allow(sidCreatorOwner, maskFull, aceFlagInherited|aceFlagInheritOnly|0x3),
	allow(sidUsers, maskReadExec, aceFlagInherited|0x3),
	allow(sidUsers, maskUsersProgramData, aceFlagInherited|0x2),
}

func names(sid string) string {
	if sid == sidSomeone {
		return `EXAMPLE\someone`
	}
	return ""
}

func TestJudgeInstallRoot(t *testing.T) {
	const root = `C:\ProgramData\HomeXDR`
	dir := func(owner string, aces ...aceInfo) pathSec {
		return pathSec{Path: root, Exists: true, Dir: true, Owner: owner, ACEs: aces}
	}
	for _, c := range []struct {
		name string
		in   pathSec
		want rootPlan
		why  string
	}{
		{"missing", pathSec{Path: root}, rootCreate, ""},
		{"locked down by the install", dir(sidAdministrators, adminDACL...), rootKeep, ""},
		{"owned by SYSTEM", dir(sidSystem, adminDACL...), rootKeep, ""},
		{"users may only read", dir(sidAdministrators, allow(sidSystem, maskFull, 0), allow(sidUsers, maskReadExec, 0)), rootKeep, ""},
		{"deny ACEs are ignored", dir(sidAdministrators, aceInfo{SID: sidUsers, Mask: maskFull}), rootKeep, ""},
		{"earlier install with ProgramData permissions", dir(sidAdministrators, programDataDACL...), rootResecure, ""},
		{"made by a user", dir(sidSomeone, programDataDACL...), rootRefuse, `owned by EXAMPLE\someone (` + sidSomeone + `)`},
		{"owner unknown", dir("", adminDACL...), rootRefuse, "owned by an unknown principal"},
		{"a junction", pathSec{Path: root, Exists: true, Dir: true, Reparse: true, Owner: sidAdministrators}, rootRefuse, "link or junction"},
		{"a file", pathSec{Path: root, Exists: true, Owner: sidAdministrators}, rootRefuse, "not a folder"},
		{"null DACL", pathSec{Path: root, Exists: true, Dir: true, Owner: sidAdministrators, NullDACL: true}, rootRefuse, "no access control list"},
		{"explicit write for a user", dir(sidAdministrators, append(adminDACL[:2:2], allow(sidSomeone, 0x2, 0))...), rootRefuse, "explicit permission"},
		{"explicit take ownership for Users", dir(sidAdministrators, append(adminDACL[:2:2], allow(sidUsers, 0x80000, 0))...), rootRefuse, sidUsers},
		{"explicit change permissions for Everyone", dir(sidAdministrators, append(adminDACL[:2:2], allow("S-1-1-0", 0x40000, 0))...), rootRefuse, "S-1-1-0"},
		{"explicit generic write", dir(sidAdministrators, append(adminDACL[:2:2], allow(sidUsers, 0x40000000, 0))...), rootRefuse, sidUsers},
		{"unknown allow ACE type", dir(sidAdministrators, append(adminDACL[:2:2], aceInfo{Allow: true, Mask: maskFull})...), rootRefuse, "unknown principal"},
	} {
		got, why := judgeInstallRoot(c.in, sidLookup{name: names})
		if got != c.want || !strings.Contains(why, c.why) {
			t.Errorf("%s: plan %d (%q), want %d (containing %q)", c.name, got, why, c.want, c.why)
		}
	}
	// The same folder made by an administrator's own account (owner is the user, who
	// also gets the CREATOR OWNER permissions) is an earlier install, not someone else's.
	adminUser := sidLookup{name: names, admin: func(sid string) bool { return sid == sidSomeone }}
	byAdmin := dir(sidSomeone, append(programDataDACL[:len(programDataDACL):len(programDataDACL)], allow(sidSomeone, maskFull, aceFlagInherited))...)
	if got, why := judgeInstallRoot(byAdmin, adminUser); got != rootResecure {
		t.Errorf("folder of an administrator's account: plan %d (%s), want re-secure", got, why)
	}
	if got, _ := judgeInstallRoot(dir(sidSomeone, adminDACL...), adminUser); got != rootKeep {
		t.Errorf("locked folder of an administrator's account: plan %d, want keep", got)
	}
	if got, _ := judgeInstallRoot(byAdmin, sidLookup{name: names, admin: func(string) bool { return false }}); got != rootRefuse {
		t.Errorf("folder of a non-administrator: plan %d, want refuse", got)
	}
}

func TestJudgeRootContents(t *testing.T) {
	const root = `C:\ProgramData\HomeXDR`
	entry := func(name, owner string, aces ...aceInfo) pathSec {
		return pathSec{Path: root + `\` + name, Exists: true, Owner: owner, ACEs: aces}
	}
	good := []pathSec{
		entry("agent.json", sidAdministrators, adminDACL...),
		entry("data", sidSystem, adminDACL...),
		entry(`data\identity.key`, sidSystem, allow(sidSystem, maskFull, aceFlagInherited)),
	}
	if why := judgeRootContents(root, good, false, sidLookup{name: names}); why != "" {
		t.Fatalf("an earlier install's files refused: %s", why)
	}
	if why := judgeRootContents(root, nil, false, sidLookup{name: names}); why != "" {
		t.Fatalf("empty folder refused: %s", why)
	}
	// Files an administrator's own account owns and may write are an administrator's.
	adminUser := sidLookup{name: names, admin: func(sid string) bool { return sid == sidSomeone }}
	mine := append(good, entry("agent.json.bak", sidSomeone, allow(sidSomeone, maskFull, aceFlagInherited)))
	if why := judgeRootContents(root, mine, false, adminUser); why != "" {
		t.Fatalf("an administrator's files refused: %s", why)
	}
	for _, c := range []struct {
		name    string
		entries []pathSec
		trunc   bool
		why     string
	}{
		{"file made by a user", append(good, entry("agent.json.new", sidSomeone, adminDACL...)), false, `EXAMPLE\someone`},
		{"user-writable file", append(good, entry("x", sidAdministrators, allow(sidUsers, 0x2, 0))), false, sidUsers},
		{"inherited user write left over", append(good, entry("x", sidAdministrators, allow(sidUsers, 0x4, aceFlagInherited))), false, sidUsers},
		{"junction", append(good, pathSec{Path: root + `\data`, Exists: true, Reparse: true, Owner: sidAdministrators}), false, "link or junction"},
		{"null DACL", append(good, pathSec{Path: root + `\x`, Exists: true, Owner: sidSystem, NullDACL: true}), false, "no access control list"},
		{"unreadable", append(good, pathSec{Path: root + `\x`, Exists: true, Err: "Access is denied."}), false, "cannot be checked"},
		{"too many entries", good, true, "too many"},
	} {
		if why := judgeRootContents(root, c.entries, c.trunc, sidLookup{name: names}); !strings.Contains(why, c.why) || why == "" {
			t.Errorf("%s: %q, want a refusal containing %q", c.name, why, c.why)
		}
	}
}

// The hash cache keeps only files that just administrators can change.
func TestOnlyAdminsWrite(t *testing.T) {
	system32 := pathSec{Owner: sidTrustedInstaller, ACEs: []aceInfo{
		allow(sidTrustedInstaller, maskFull, 0),
		allow(sidAdministrators, maskReadExec, aceFlagInherited),
		allow(sidSystem, maskReadExec, aceFlagInherited),
		allow(sidUsers, maskReadExec, aceFlagInherited),
		allow("S-1-15-2-1", maskReadExec, aceFlagInherited), // ALL APPLICATION PACKAGES
	}}
	if !onlyAdminsWrite(system32) {
		t.Error("a System32 executable is not cacheable")
	}
	if !onlyAdminsWrite(pathSec{Owner: strings.ToLower(sidTrustedInstaller), ACEs: system32.ACEs}) {
		t.Error("SID case matters")
	}
	profile := pathSec{Owner: sidSomeone, ACEs: []aceInfo{allow(sidSystem, maskFull, 0), allow(sidSomeone, maskFull, 0)}}
	if onlyAdminsWrite(profile) {
		t.Error("a file in a user's profile is cacheable")
	}
	adminOwnedUserWritable := pathSec{Owner: sidAdministrators, ACEs: []aceInfo{allow(sidUsers, 0x6, aceFlagInherited)}}
	if onlyAdminsWrite(adminOwnedUserWritable) {
		t.Error("a file users can write is cacheable")
	}
	if onlyAdminsWrite(pathSec{Owner: sidAdministrators, NullDACL: true}) {
		t.Error("a file without a DACL is cacheable")
	}
	if onlyAdminsWrite(pathSec{Owner: sidSomeone, ACEs: adminDACL}) {
		t.Error("a file owned by a user is cacheable (owners can rewrite the DACL)")
	}
}
