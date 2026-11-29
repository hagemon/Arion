package bootstrap

import (
	"os"
	"path/filepath"
	"strings"
)

// isBetaBuild reports whether this process is running as the side-by-side
// Arion Beta app bundle (built with ARION_BETA=1) or explicitly opted in via
// ARION_BETA=1, so mutable state, Keychain items and IME integration stay
// isolated from the official Arion installation.
func isBetaBuild() bool {
	if os.Getenv("ARION_BETA") == "1" {
		return true
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	return isBetaExecutablePath(exe)
}

func isBetaExecutablePath(exe string) bool {
	cleaned := filepath.ToSlash(exe)
	return strings.Contains(cleaned, "/Arion Beta.app/") || filepath.Base(exe) == "Arion Beta"
}

// desktopProfile separates mutable development and beta state and OS credentials from releases.
func desktopProfile(development bool) string {
	if development {
		return "Arion Dev"
	}
	if isBetaBuild() {
		return "Arion Beta"
	}
	return "Arion"
}
