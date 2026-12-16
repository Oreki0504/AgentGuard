package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func checkAppArmorProfiles(r *report, dir string) {
	for _, name := range []string{"agentguard-launcher", "workload"} {
		profile, err := enforcingProfile(dir, name)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				r.add("apparmor", "profile loaded", statusWarn, "unknown (cannot verify %s: %v)", name, err)
			} else {
				r.add("apparmor", "profile loaded", statusFail, "%s: %v", name, err)
			}
			return
		}
		dir = filepath.Join(profile, "profiles")
	}
	r.add("apparmor", "profile loaded", statusOK, "agentguard-launcher and agentguard-launcher//workload (enforce)")
}

// AppArmor appends a unique ID to each profile directory. Check its name
// file and descend only through the verified launcher's child profiles.
func enforcingProfile(dir, name string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), name+".") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		actual, err := os.ReadFile(filepath.Join(path, "name"))
		if err != nil {
			return "", err
		}
		if strings.TrimSuffix(string(actual), "\n") != name {
			continue
		}
		mode, err := os.ReadFile(filepath.Join(path, "mode"))
		if err != nil {
			return "", err
		}
		if value := strings.TrimSpace(string(mode)); value != "enforce" {
			return "", fmt.Errorf("mode %q, expected enforce", value)
		}
		return path, nil
	}
	return "", errors.New("profile is not loaded")
}
