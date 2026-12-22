//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// keepOwner donne à f le propriétaire du fichier qu'il va remplacer (ou, à défaut, du dossier).
// Sans cela, un "zinc useradd" lancé en root rendrait la base illisible pour le service.
func keepOwner(f *os.File, path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(path)
	if err != nil {
		if st, err = os.Stat(filepath.Dir(path)); err != nil {
			return err
		}
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return f.Chown(int(sys.Uid), int(sys.Gid))
	}
	return nil
}
