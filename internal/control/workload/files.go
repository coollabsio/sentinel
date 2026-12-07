package workload

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// Workload files (decision 0023): files and empty directories that Coolify
// sends with workload.deploy and that Sentinel bind-mounts into the
// container, like the `content:` mounts of Compose in v4. Each container name
// has its own host directory, rewritten on every deploy and deleted with the
// container. Contents are never logged.
const (
	filesDir             = "var/lib/coolify/workload-files"
	maxFiles             = 64
	maxFileBytes         = 1024 * 1024
	maxTotalFileBytes    = 4 * 1024 * 1024
	defaultFileMode      = 0o644
	defaultDirectoryMode = 0o755
)

var forbiddenPrefixes = []string{"/proc", "/sys", "/dev", "/run/secrets"}

// filesContainerDir is the host directory of one container name.
func filesContainerDir(root, container string) string {
	return filepath.Join(root, filesDir, container)
}

// fileHostPath is the host path of one entry, under filesContainerDir.
func fileHostPath(root, container, path string) string {
	return filepath.Join(filesContainerDir(root, container), strings.TrimLeft(path, "/"))
}

func validFilePath(path string) bool {
	if len(path) > 4_096 || !strings.HasPrefix(path, "/") || path == "/" ||
		strings.HasSuffix(path, "/") || strings.Contains(path, "//") ||
		strings.ContainsFunc(path, func(r rune) bool { return r == ',' || unicode.IsControl(r) }) {
		return false
	}
	for _, component := range strings.Split(path, "/")[1:] {
		if component == "" || component == "." || component == ".." {
			return false
		}
	}
	return !slices.ContainsFunc(forbiddenPrefixes, func(prefix string) bool {
		return path == prefix || strings.HasPrefix(path, prefix+"/")
	})
}

func fileMode(file *controlv1.WorkloadFile) (os.FileMode, error) {
	if file.GetMode() == "" {
		if file.GetDirectory() {
			return defaultDirectoryMode, nil
		}
		return defaultFileMode, nil
	}
	invalid := fmt.Errorf("The mode of the file %s is invalid.", file.GetPath())
	text := file.GetMode()
	if len(text) < 3 || len(text) > 4 || strings.ContainsFunc(text, func(r rune) bool { return r < '0' || r > '7' }) {
		return 0, invalid
	}
	mode, err := strconv.ParseUint(text, 8, 32)
	if err != nil || mode > 0o777 {
		return 0, invalid
	}
	return os.FileMode(mode), nil
}

// fileMountArgs validates the files of the request and returns their
// --mount arguments.
func fileMountArgs(root string, request *controlv1.WorkloadDeployRequest) ([]string, error) {
	files := request.GetFiles()
	if len(files) == 0 {
		return nil, nil
	}
	if len(files) > maxFiles {
		return nil, errors.New("The workload has too many files.")
	}
	volumePaths := usedPaths(request, false, false)
	paths := make(map[string]bool, len(files))
	total := 0
	for _, file := range files {
		path := file.GetPath()
		if !validFilePath(path) {
			return nil, errors.New("A file path is invalid.")
		}
		if paths[path] || volumePaths[path] {
			return nil, fmt.Errorf("The path %s is used twice.", path)
		}
		paths[path] = true
		if file.GetDirectory() && len(file.GetContent()) > 0 {
			return nil, fmt.Errorf("The directory %s cannot have content.", path)
		}
		if len(file.GetContent()) > maxFileBytes {
			return nil, fmt.Errorf("The file %s is larger than 1 MiB.", path)
		}
		total += len(file.GetContent())
		if _, err := fileMode(file); err != nil {
			return nil, err
		}
	}
	if total > maxTotalFileBytes {
		return nil, errors.New("The files of the workload are larger than 4 MiB together.")
	}
	// A file cannot hold another entry below it.
	for _, file := range files {
		if file.GetDirectory() {
			continue
		}
		prefix := file.GetPath() + "/"
		if slices.ContainsFunc(files, func(other *controlv1.WorkloadFile) bool { return strings.HasPrefix(other.GetPath(), prefix) }) {
			return nil, fmt.Errorf("The file %s cannot contain other files.", file.GetPath())
		}
	}
	args := make([]string, 0, len(files)*2)
	for _, file := range files {
		args = append(args, "--mount", fmt.Sprintf("type=bind,source=%s,target=%s", fileHostPath(root, request.GetName(), file.GetPath()), file.GetPath()))
	}
	return args, nil
}

// writeFiles replaces the host directory of the container with the files of
// the request. Without files, the directory is deleted. Call fileMountArgs
// first: it validates the request.
func writeFiles(root string, request *controlv1.WorkloadDeployRequest) error {
	if err := removeFiles(root, request.GetName()); err != nil {
		return err
	}
	if len(request.GetFiles()) == 0 {
		return nil
	}
	dirError := errors.New("The workload file directory could not be created.")
	if err := os.MkdirAll(filepath.Join(root, filesDir), 0o700); err != nil {
		return dirError
	}
	if err := os.Mkdir(filesContainerDir(root, request.GetName()), 0o700); err != nil {
		return dirError
	}
	// Directories first, so a file below a directory entry keeps its mode.
	files := slices.Clone(request.GetFiles())
	slices.SortStableFunc(files, func(a, b *controlv1.WorkloadFile) int {
		if a.GetDirectory() != b.GetDirectory() {
			if a.GetDirectory() {
				return -1
			}
			return 1
		}
		return len(a.GetPath()) - len(b.GetPath())
	})
	for _, file := range files {
		failure := fmt.Errorf("The file %s could not be written.", file.GetPath())
		path := fileHostPath(root, request.GetName(), file.GetPath())
		// Parents inside the container directory are visible in a mounted
		// directory, so the container user must be able to pass them.
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return failure
		}
		mode, err := fileMode(file)
		if err != nil {
			return err
		}
		if file.GetDirectory() {
			if err := os.Mkdir(path, mode); err != nil {
				if info, statErr := os.Stat(path); !errors.Is(err, os.ErrExist) || statErr != nil || !info.IsDir() {
					return failure
				}
			}
		} else if err := writeNewFile(path, file.GetContent(), mode); err != nil {
			return failure
		}
		// The process umask must not change the requested mode.
		if err := os.Chmod(path, mode); err != nil {
			return failure
		}
	}
	return nil
}

func writeNewFile(path string, content []byte, mode os.FileMode) error {
	handle, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = handle.Write(content)
	if closeErr := handle.Close(); err == nil {
		err = closeErr
	}
	return err
}

// removeFiles deletes the host directory of the container. It succeeds when
// there is none.
func removeFiles(root, container string) error {
	if err := os.RemoveAll(filesContainerDir(root, container)); err != nil {
		return errors.New("The workload files could not be deleted.")
	}
	return nil
}
