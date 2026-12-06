package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func checkDirectory(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("vault path must be absolute")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || (int(stat.Uid) != os.Geteuid() && stat.Uid != 0) {
			return fmt.Errorf("untrusted vault directory")
		}
		if dir == filepath.Dir(path) {
			if int(stat.Uid) != os.Geteuid() || info.Mode().Perm()&0077 != 0 {
				return fmt.Errorf("vault directory must be service-owned with 0700 permissions")
			}
		} else if info.Mode().Perm()&0022 != 0 && !(info.Mode()&os.ModeSticky != 0 && stat.Uid == 0) {
			return fmt.Errorf("writable vault ancestor")
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	return nil
}

func readFile(path string) ([]byte, error) {
	if err := checkDirectory(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || int(stat.Uid) != os.Geteuid() || info.Mode().Perm()&0077 != 0 || info.Size() > maxFile {
		return nil, fmt.Errorf("unsafe vault file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(data) > maxFile {
		return nil, fmt.Errorf("cannot read vault file")
	}
	return data, nil
}

func atomicWrite(path string, data []byte, create bool) error {
	if err := checkDirectory(path); err != nil {
		return err
	}
	if len(data) > maxFile {
		return ErrInvalid
	}
	if !create {
		if _, err := readFile(path); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vault-*.age")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if create {
		// link publishes exclusively, so initialization cannot overwrite a backup.
		if err = os.Link(tmp.Name(), path); errors.Is(err, os.ErrExist) {
			return ErrExists
		}
	} else {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return err
	}
	os.Remove(tmp.Name())
	// The rename/link is committed. A directory fsync is best effort: reporting
	// it as a failed write would leave disk and in-memory passwords inconsistent.
	if dir, e := os.Open(filepath.Dir(path)); e == nil {
		_ = dir.Sync()
		dir.Close()
	}
	return nil
}
