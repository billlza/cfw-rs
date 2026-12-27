package main

import (
	"os"
	"path/filepath"
	"strings"
)

// Case folding is only a cheap prefilter. Some different Windows filenames
// have the same Unicode fold. Never infer file identity from that fold, or
// remember a result across replacement, installation or directory changes.
func sameImageUnderRoot(root, observed, candidate string) bool {
	if !strings.EqualFold(observed, candidate) || !filepath.IsLocal(observed) || !filepath.IsLocal(candidate) {
		return false
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer dir.Close()
	image, err := dir.Lstat(observed)
	if err != nil || !image.Mode().IsRegular() {
		return false
	}
	other, err := dir.Lstat(candidate)
	return err == nil && other.Mode().IsRegular() && os.SameFile(image, other)
}
