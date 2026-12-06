package server

import (
	"path/filepath"
)

// Check both lexical and resolved paths. Protect ancestors on destructive
// operations so deleting a parent cannot remove the credentials indirectly.
func (s *Server) protectedPath(path string, ancestors bool) bool {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return true
	}
	for _, protected := range s.protectedPaths {
		if protected == "" {
			continue
		}
		target, err := filepath.Abs(protected)
		if err != nil {
			return true
		}
		for _, candidate := range []string{absolute, resolveExisting(absolute)} {
			for _, p := range []string{target, resolveExisting(target)} {
				if candidate == p || isWithinDir(candidate, p) || (ancestors && isWithinDir(p, candidate)) {
					return true
				}
			}
		}
	}
	return false
}
