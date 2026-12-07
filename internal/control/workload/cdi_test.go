package workload

import (
	"path/filepath"
	"testing"
)

const nvidiaCtkYAML = `---
cdiVersion: 0.5.0
containerEdits:
  deviceNodes:
  - path: /dev/nvidia-modeset
  - path: /dev/nvidiactl
  env:
  - NVIDIA_VISIBLE_DEVICES=void
  hooks:
  - args:
    - nvidia-cdi-hook
    - create-symlinks
    hookName: createContainer
    path: /usr/bin/nvidia-cdi-hook
  mounts:
  - containerPath: /usr/bin/nvidia-smi
    hostPath: /usr/bin/nvidia-smi
    options:
    - ro
devices:
- containerEdits:
    deviceNodes:
    - path: /dev/nvidia0
  name: "0"
- containerEdits:
    deviceNodes:
    - path: /dev/nvidia0
  name: GPU-6a3c1f0e-1d2b-4c6a-9b5e-2f8e7d6c5b4a
- containerEdits:
    deviceNodes:
    - path: /dev/nvidia1
  name: '1'
- containerEdits:
    deviceNodes:
    - path: /dev/nvidia0
    - path: /dev/nvidia1
  name: all
kind: nvidia.com/gpu
`

const cdiJSONSpec = `{"cdiVersion":"0.6.0","kind":"nvidia.com/gpu","devices":[{"name":"0","containerEdits":{"deviceNodes":[{"path":"/dev/nvidia0"}]}},{"name":"all","containerEdits":{}}],"containerEdits":{}}`

func TestParsesTheYamlOfNvidiaCtk(t *testing.T) {
	names, gpu, err := parseCDIYAML(nvidiaCtkYAML)
	if err != nil || !gpu {
		t.Fatal(gpu, err)
	}
	assertEqual(t, names, []string{"0", "GPU-6a3c1f0e-1d2b-4c6a-9b5e-2f8e7d6c5b4a", "1", "all"})
	indented := "kind: nvidia.com/gpu\ndevices:\n  - name: \"0\"\n    containerEdits:\n      deviceNodes:\n        - path: /dev/nvidia0\n  - name: all\n"
	names, gpu, err = parseCDIYAML(indented)
	if err != nil || !gpu {
		t.Fatal(gpu, err)
	}
	assertEqual(t, names, []string{"0", "all"})
	if _, gpu, err := parseCDIYAML("kind: amd.com/gpu\ndevices:\n- name: \"0\"\n"); err != nil || gpu {
		t.Fatal(gpu, err)
	}
}

func TestParsesAJsonSpec(t *testing.T) {
	names, gpu, err := parseCDIJSON(cdiJSONSpec)
	if err != nil || !gpu {
		t.Fatal(gpu, err)
	}
	assertEqual(t, names, []string{"0", "all"})
	if _, gpu, err := parseCDIJSON(`{"kind":"vendor.com/net","devices":[{"name":"x"}]}`); err != nil || gpu {
		t.Fatal(gpu, err)
	}
}

func TestRefusesABrokenSpec(t *testing.T) {
	for _, spec := range []string{
		"kind: nvidia.com/gpu\ndevices: [{name: \"0\"}]\n",
		"kind: nvidia.com/gpu\ndevices:\n- name: *anchor\n",
		"devices:\n- name: \"0\"\n",
		"kind: nvidia.com/gpu\ndevices:\n",
		"kind: nvidia.com/gpu\ndevices:\n- name: ../../dev/sda\n",
		"kind: nvidia.com/gpu\ndevices:\n- name: \"0\"\n---\nkind: nvidia.com/gpu\n",
		"kind: nvidia.com/gpu\ndevices:\n\t- name: \"0\"\n",
		"not yaml",
	} {
		if _, _, err := parseCDIYAML(spec); err == nil {
			t.Fatalf("%q must be refused", spec)
		}
	}
	if _, _, err := parseCDIJSON(`{"kind":"nvidia.com/gpu"`); err == nil {
		t.Fatal("truncated JSON")
	}
	if _, _, err := parseCDIJSON(`{"kind":"nvidia.com/gpu","devices":[{"name":"a b"}]}`); err == nil {
		t.Fatal("invalid device name")
	}
}

func TestReportsTheInventoryOfBothDirectories(t *testing.T) {
	root := t.TempDir()
	assertEqual(t, inventory(root), gpuInventory{devices: []string{}, check: "No CDI spec for nvidia.com/gpu in /etc/cdi or /var/run/cdi."})
	writeFile(t, filepath.Join(root, "etc/cdi/nvidia.yaml"), nvidiaCtkYAML)
	writeFile(t, filepath.Join(root, "var/run/cdi/nvidia.json"), cdiJSONSpec)
	writeFile(t, filepath.Join(root, "var/run/cdi/other.yaml"), "kind: vendor.com/net\ndevices:\n- name: x\n")
	writeFile(t, filepath.Join(root, "etc/cdi/README.txt"), "ignored")
	found := inventory(root)
	assertEqual(t, found.devices, []string{
		"nvidia.com/gpu=0",
		"nvidia.com/gpu=1",
		"nvidia.com/gpu=GPU-6a3c1f0e-1d2b-4c6a-9b5e-2f8e7d6c5b4a",
		"nvidia.com/gpu=all",
	})
	assertEqual(t, found.check, "Found 2 NVIDIA GPU devices (4 CDI names) in /etc/cdi/nvidia.yaml, /var/run/cdi/nvidia.json.")
}

func TestABrokenSpecAddsNoDevices(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/cdi/nvidia.yaml"), "kind: nvidia.com/gpu\ndevices: [x]\n")
	found := inventory(root)
	assertEqual(t, len(found.devices), 0)
	assertEqual(t, found.check, "Could not parse /etc/cdi/nvidia.yaml: the devices are not a block list.")
}

func TestGivesDevicesOfTheInventoryOnly(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/cdi/nvidia.yaml"), nvidiaCtkYAML)
	args, err := deviceArgs(root, []string{"nvidia.com/gpu=0", "nvidia.com/gpu=all"})
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, args, []string{"--device", "nvidia.com/gpu=0", "--device", "nvidia.com/gpu=all"})
	_, err = deviceArgs(root, []string{"nvidia.com/gpu=7"})
	assertError(t, err, "The GPU device nvidia.com/gpu=7 is not in the CDI specs of the Node.")
	for _, name := range []string{"amd.com/gpu=0", "nvidia.com/gpu", "nvidia.com/gpu=", "/dev/sda", "nvidia.com/gpu=0,/dev/sda"} {
		_, err := deviceArgs(root, []string{name})
		assertError(t, err, "A GPU device must be a CDI name of the kind nvidia.com/gpu.", name)
	}
	_, err = deviceArgs(root, []string{"nvidia.com/gpu=0", "nvidia.com/gpu=0"})
	assertError(t, err, "The GPU device nvidia.com/gpu=0 is set twice.")
	if _, err := deviceArgs(t.TempDir(), []string{"nvidia.com/gpu=0"}); err == nil {
		t.Fatal("an empty Node has no devices")
	}
}
