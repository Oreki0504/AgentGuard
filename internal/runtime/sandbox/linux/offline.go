package linux

// OfflineFiles adds a small offline development environment for the reference
// project on Ubuntu amd64. BusyBox dispatches on argv[0]. Applet names are
// convenience mappings, not an authority mechanism.
func OfflineFiles() ([]File, error) {
	files, err := ShellFiles()
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"ls", "cat", "grep", "sed", "find", "head", "tail", "wc", "diff", "mv", "rm", "mkdir", "sort", "tr"} {
		files = append(files, File{Source: "/usr/bin/busybox", Target: "/bin/" + name})
	}
	return files, nil
}
