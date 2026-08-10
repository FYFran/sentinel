package runner

import (
	"os"
	"os/exec"
)

// isGitRepo checks if the given directory is inside a git repository.
func isGitRepo(dir string) bool {
	cmd := exec.Command("git", "rev-parse", "--git-dir")
	cmd.Dir = dir
	cmd.Stderr = nil
	cmd.Stdout = nil
	err := cmd.Run()
	return err == nil
}

// isGitleaksConfigPresent checks if .gitleaks.toml exists near the target.
func isGitleaksConfigPresent(dir string) bool {
	candidates := []string{
		dir + "/.gitleaks.toml",
		".gitleaks.toml",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}
