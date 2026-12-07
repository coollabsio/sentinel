package volumes

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func TestValidVolumeNameAndNames(t *testing.T) {
	for name, want := range map[string]bool{
		"coolify-vol-abc123":                     true,
		"coolify-vol-" + strings.Repeat("a", 64): true,
		"coolify-vol-" + strings.Repeat("a", 65): false,
		"coolify-vol-":                           false,
		"coolify-vol-ABC":                        false,
		"coolify-vol-a_b":                        false,
		"vol-abc":                                false,
	} {
		if got := ValidVolumeName(name); got != want {
			t.Errorf("%s: got %v", name, got)
		}
	}
	many := make([]string, 33)
	for i := range many {
		many[i] = "coolify-vol-" + strings.Repeat("a", i+1)
	}
	for _, test := range []struct {
		names []string
		want  string
	}{
		{nil, "The number of volumes is invalid."},
		{many, "The number of volumes is invalid."},
		{[]string{"coolify-vol-a", "bad"}, "A volume name is invalid."},
		{[]string{"coolify-vol-a", "coolify-vol-b", "coolify-vol-a"}, "A volume is listed twice."},
		{many[:32], ""},
	} {
		err := ValidateNames(test.names)
		if got := ""; err != nil {
			got = err.Error()
			if got != test.want {
				t.Errorf("%v: got %q, want %q", test.names, got, test.want)
			}
		} else if test.want != "" {
			t.Errorf("%v: no error, want %q", test.names, test.want)
		}
	}
}

func mount(name, path string, readOnly bool) *controlv1.WorkloadVolumeMount {
	return &controlv1.WorkloadVolumeMount{VolumeName: name, ContainerPath: path, ReadOnly: readOnly}
}

func TestMountArgs(t *testing.T) {
	args, err := MountArgs([]*controlv1.WorkloadVolumeMount{
		mount("coolify-vol-data", "/var/lib/data", false),
		mount("coolify-vol-conf", "/etc/app/./conf", true),
	})
	want := []string{
		"--mount", "type=volume,source=coolify-vol-data,target=/var/lib/data",
		"--mount", "type=volume,source=coolify-vol-conf,target=/etc/app/./conf,ro",
	}
	if err != nil || !reflect.DeepEqual(args, want) {
		t.Fatalf("got %q, %v", args, err)
	}
	if args, err := MountArgs(nil); err != nil || len(args) != 0 {
		t.Fatalf("got %q, %v", args, err)
	}

	tooMany := make([]*controlv1.WorkloadVolumeMount, 33)
	for i := range tooMany {
		tooMany[i] = mount("coolify-vol-a", "/data", false)
	}
	cases := map[string][]*controlv1.WorkloadVolumeMount{
		"The workload has too many volume mounts.": tooMany,
		"A volume name is invalid.":                {mount("data", "/data", false)},
		"Two volume mounts use the same path.":     {mount("coolify-vol-a", "/data", false), mount("coolify-vol-b", "/data", true)},
	}
	for _, path := range []string{"", "data", "/", "/data/", "/a//b", "/a/../b", "/..", "/a,b", "/a\nb", "/a\u0085b", "/" + strings.Repeat("a", 4_096)} {
		if _, err := MountArgs([]*controlv1.WorkloadVolumeMount{mount("coolify-vol-a", path, false)}); err == nil || err.Error() != "A volume mount path is invalid." {
			t.Errorf("path %q: got %v", path, err)
		}
	}
	for want, mounts := range cases {
		if _, err := MountArgs(mounts); err == nil || err.Error() != want {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	if _, err := MountArgs([]*controlv1.WorkloadVolumeMount{mount("coolify-vol-a", "/"+strings.Repeat("a", 4_095), false)}); err != nil {
		t.Errorf("the longest path: %v", err)
	}
}

func TestParseVolumes(t *testing.T) {
	for _, output := range []string{"", " \n\t\f\r"} {
		if volumes, err := ParseVolumes([]byte(output)); err != nil || volumes == nil || len(volumes) != 0 {
			t.Errorf("%q: got %v, %v", output, volumes, err)
		}
	}
	output := `[
		{"Name":"coolify-vol-a","Labels":{"coolify.managed":"true","coolify.volume":"a","n":1},"CreatedAt":"2024-05-06T07:08:09.123456789+02:00"},
		{"Name":"other","Labels":{"coolify.managed":"false"}},
		{"Name":"unlabeled","Labels":null},
		{"Name":"coolify-vol-b","Labels":{"coolify.managed":"true"},"CreatedAt":"1970-01-01T00:00:00Z"},
		{"Name":"coolify-vol-c","Labels":{"coolify.managed":"true"},"CreatedAt":"yesterday"}
	]` + "\n"
	volumes, err := ParseVolumes([]byte(output))
	if err != nil || len(volumes) != 3 {
		t.Fatalf("got %v, %v", volumes, err)
	}
	first := volumes[0]
	if first.GetName() != "coolify-vol-a" ||
		!reflect.DeepEqual(first.GetLabels(), map[string]string{"coolify.managed": "true", "coolify.volume": "a"}) ||
		first.CreatedAtUnixMs == nil || *first.CreatedAtUnixMs != 1714972089123 {
		t.Errorf("got %v", first)
	}
	if volumes[1].GetName() != "coolify-vol-b" || volumes[1].CreatedAtUnixMs != nil ||
		volumes[2].GetName() != "coolify-vol-c" || volumes[2].CreatedAtUnixMs != nil {
		t.Errorf("got %v", volumes[1:])
	}

	for output, want := range map[string]string{
		"null":              "Podman returned invalid volume data.",
		"{}":                "Podman returned invalid volume data.",
		"[] []":             "Podman returned invalid volume data.",
		`[{"Name":"\xff"}]`: "Podman returned invalid volume data.",
		"[1]":               "Podman returned a volume without a name.",
		`[{"Name":""}]`:     "Podman returned a volume without a name.",
		`[{"Name":7}]`:      "Podman returned a volume without a name.",
		"[" + strings.Repeat("{},", 10_000) + "{}]": "Podman returned too many volumes.",
	} {
		if _, err := ParseVolumes([]byte(output)); err == nil || err.Error() != want {
			t.Errorf("%.40q: got %v, want %q", output, err, want)
		}
	}
}

// fakePodman writes a podman script that logs its arguments, answers
// `volume exists` from the existing names, and `ps` with users.
func fakePodman(t *testing.T, existing []string, users map[string]string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	script := "#!/bin/sh\necho \"$*\" >> " + log + "\ncase \"$*\" in\n"
	for _, name := range existing {
		script += "\"volume exists " + name + "\") exit 0;;\n"
		script += "\"volume rm " + name + "\") exit 0;;\n"
	}
	for name, user := range users {
		script += "\"ps --all --filter volume=" + name + " --format {{.Names}}\") printf '" + user + "'; exit 0;;\n"
	}
	script += "\"volume exists \"*) exit 1;;\nesac\nexit 0\n"
	podman := filepath.Join(dir, "podman")
	if err := os.WriteFile(podman, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return podman, log
}

func TestDelete(t *testing.T) {
	podman, log := fakePodman(t, []string{"coolify-vol-a"}, nil)
	result, err := Delete(podman, &controlv1.VolumeDeleteRequest{Names: []string{"coolify-vol-a", "coolify-vol-b"}})
	if err != nil || !reflect.DeepEqual(result.GetDeleted(), []string{"coolify-vol-a"}) || !reflect.DeepEqual(result.GetMissing(), []string{"coolify-vol-b"}) {
		t.Fatalf("got %v, %v", result, err)
	}
	calls, _ := os.ReadFile(log)
	want := "volume exists coolify-vol-a\nps --all --filter volume=coolify-vol-a --format {{.Names}}\n" +
		"volume exists coolify-vol-b\nvolume rm coolify-vol-a\n"
	if string(calls) != want {
		t.Errorf("podman calls\n%s", calls)
	}

	podman, log = fakePodman(t, []string{"coolify-vol-a", "coolify-vol-b"}, map[string]string{"coolify-vol-b": "web\\r\\napi\\n"})
	_, err = Delete(podman, &controlv1.VolumeDeleteRequest{Names: []string{"coolify-vol-a", "coolify-vol-b"}})
	if err == nil || err.Error() != "The volume coolify-vol-b is used by the container web, api." {
		t.Fatalf("got %v", err)
	}
	if calls, _ := os.ReadFile(log); strings.Contains(string(calls), "volume rm") {
		t.Errorf("a rejected request deleted a volume:\n%s", calls)
	}

	if _, err := Delete(podman, &controlv1.VolumeDeleteRequest{}); err == nil || err.Error() != "The number of volumes is invalid." {
		t.Errorf("got %v", err)
	}
}

func TestEnsureVolumesCreatesOnlyMissingVolumes(t *testing.T) {
	podman, log := fakePodman(t, []string{"coolify-vol-a"}, nil)
	if err := EnsureVolumes(podman, []string{"coolify-vol-a", "coolify-vol-b"}); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(log)
	want := "volume exists coolify-vol-a\nvolume exists coolify-vol-b\n" +
		"volume create --label coolify.managed=true --label coolify.volume=b coolify-vol-b\n"
	if string(calls) != want {
		t.Errorf("podman calls\n%s", calls)
	}
}
