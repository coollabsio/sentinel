package logarchive

import "testing"

const targetID = "0123456789abcdef0123"

func TestBuildsTheArchivePath(t *testing.T) {
	target, ok := targetFromContainer(targetID, "/web-abc", map[string]string{
		"coolify.managed":         "true",
		"coolify.applicationUuid": "app1",
	})
	if !ok {
		t.Fatal("not a target")
	}
	if got, want := target.Path("/app/db/container-logs"), "/app/db/container-logs/app1/web-abc.0123456789ab.log"; got != want {
		t.Fatalf("path = %q, want %q", got, want)
	}
}

func TestOwnerLabelsFollowPrecedence(t *testing.T) {
	for _, tc := range []struct {
		labels map[string]string
		owner  string
	}{
		{map[string]string{"coolify.managed": "true", "coolify.databaseUuid": "db1", "coolify.serviceUuid": "svc1", "coolify.applicationUuid": "app1"}, "app1"},
		{map[string]string{"coolify.managed": "true", "coolify.databaseUuid": "db1", "coolify.serviceUuid": "svc1"}, "svc1"},
		{map[string]string{"coolify.managed": "true", "coolify.databaseUuid": "db1"}, "db1"},
	} {
		target, ok := targetFromContainer(targetID, "c", tc.labels)
		if !ok || target.Owner != tc.owner {
			t.Errorf("owner = %q, %v; want %q", target.Owner, ok, tc.owner)
		}
	}
}

func TestSkipsUnmanagedAndOwnerlessContainers(t *testing.T) {
	for _, labels := range []map[string]string{
		{"coolify.applicationUuid": "app1"},
		{"coolify.managed": "false", "coolify.applicationUuid": "app1"},
		{"coolify.managed": "true"},
	} {
		if _, ok := targetFromContainer(targetID, "c", labels); ok {
			t.Errorf("%v is a target", labels)
		}
	}
}

func TestSkipsUnsafeOwnerOrName(t *testing.T) {
	for _, tc := range [][2]string{{"..", "c"}, {"a/b", "c"}, {"", "c"}, {"app1", "../etc"}, {"app1", "a/b"}} {
		labels := map[string]string{"coolify.managed": "true", "coolify.serviceUuid": tc[0]}
		if _, ok := targetFromContainer(targetID, tc[1], labels); ok {
			t.Errorf("%s %s is a target", tc[0], tc[1])
		}
	}
}

func TestValidatesSegments(t *testing.T) {
	for _, ok := range []string{"a", "app-1", "x_y.z", "A9.log"} {
		if !isSafeSegment(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", ".", "..", "a..b", "-a", ".hidden", "_a", "a/b", "/a", "a b", `a\b`, "é"} {
		if isSafeSegment(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
