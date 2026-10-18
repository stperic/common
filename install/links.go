// Package install provides filesystem primitives for caller-owned installation trees.
package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Link names a symlink and its new target, relative to the link's parent or absolute.
type Link struct{ Path, Target string }

// ReplaceLinks preflights existing links, then replaces them in the given order.
// On failure it restores changed links and reports restoration errors too.
// The caller validates targets and serializes writers. Each rename is atomic;
// a group of several links is not atomic across a process or machine crash.
func ReplaceLinks(links []Link) error { return replaceLinks(links, ReplaceSymlink) }

func replaceLinks(links []Link, replace func(string, string) error) error {
	previous := make([]string, len(links))
	seen := make(map[string]bool)
	for n, link := range links {
		key, err := filepath.Abs(link.Path)
		if err != nil {
			return err
		}
		if link.Target == "" || seen[key] {
			return fmt.Errorf("empty target or duplicate link: %s", link.Path)
		}
		seen[key] = true
		previous[n], err = os.Readlink(link.Path)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("read %s: %w", link.Path, err)
		}
	}
	for n, link := range links {
		if err := replace(link.Target, link.Path); err != nil {
			for p := n - 1; p >= 0; p-- {
				var restore error
				if previous[p] == "" {
					restore = os.Remove(links[p].Path)
				} else {
					restore = replace(previous[p], links[p].Path)
				}
				if restore != nil {
					err = errors.Join(err, fmt.Errorf("restore %s: %w", links[p].Path, restore))
				}
			}
			return err
		}
	}
	return nil
}

// ReplaceSymlink publishes target at link through a same-directory rename.
// The parent is caller-owned. Existing ordinary files must be rejected by the caller.
func ReplaceSymlink(target, link string) error {
	tmp := link + ".tmp"
	_ = os.Remove(tmp)
	defer os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return fmt.Errorf("create symlink %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, link); err != nil {
		return fmt.Errorf("move symlink into place at %s: %w", link, err)
	}
	return nil
}
