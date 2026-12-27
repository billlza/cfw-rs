package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProcessSpellingRequiresFileIdentity(t *testing.T) {
	root := t.TempDir()
	for _, names := range [][3]string{
		{"k", "K", "K"}, {"s", "S", "ſ"}, {"σ", "Σ", "ς"}, {"å", "Å", "Å"}, {"μ", "Μ", "µ"},
	} {
		image := names[0] + "[1]+.exe"
		path := filepath.Join(root, image)
		if err := os.WriteFile(path, []byte("image"), 0600); err != nil {
			t.Fatal(err)
		}
		actual, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, letter := range names[1:] {
			alias := letter + "[1]+.EXE"
			if !strings.EqualFold(image, alias) {
				t.Fatal("invalid case-fold fixture")
			}
			otherPath := filepath.Join(root, alias)
			info, err := os.Stat(otherPath)
			if errors.Is(err, os.ErrNotExist) {
				if sameImageUnderRoot(root, image, alias) {
					t.Fatalf("absent %q matched", alias)
				}
				if i == 0 {
					err = os.Link(path, otherPath)
				} else {
					err = os.WriteFile(otherPath, []byte("distinct"), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				info, err = os.Stat(otherPath)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, want := sameImageUnderRoot(root, image, alias), os.SameFile(actual, info); got != want {
				t.Errorf("%q vs %q: got %v, same file %v", image, alias, got, want)
			}
		}
	}
	for _, name := range []string{root, "..", ".", "../image.exe"} {
		if sameImageUnderRoot(root, name, name) {
			t.Errorf("accepted non-image %q", name)
		}
	}
}
