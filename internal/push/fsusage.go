package push

import "golang.org/x/sys/unix"

// RootUsedPercentage is the root filesystem usage as a whole percentage,
// truncated rather than rounded.
func RootUsedPercentage() (uint64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs("/", &stat); err != nil {
		return 0, err
	}
	blockSize := uint64(stat.Bsize)
	total := stat.Blocks * blockSize
	free := stat.Bfree * blockSize
	if total == 0 {
		return 0, nil
	}
	used := uint64(0)
	if total > free {
		used = total - free
	}
	return uint64(float64(used) / float64(total) * 100), nil
}
