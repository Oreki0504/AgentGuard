package project

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"unicode/utf8"
)

const MaxPatchBytes = 256 << 20

// WritePatch emits a Git-compatible text patch against the original snapshot,
// never the current checkout. The caller must discard its private staging
// file on any error and publish it only after successful task cleanup.
func (s *Snapshot) WritePatch(ctx context.Context, workspacePath string, w io.Writer) error {
	return s.writePatch(ctx, workspacePath, w, limits{MaxImportBytes, MaxImportEntries}, MaxPatchBytes)
}

func (s *Snapshot) writePatch(ctx context.Context, workspacePath string, w io.Writer, changed limits, encoded int64) error {
	if s == nil || len(s.files) == 0 || w == nil {
		return errors.New("missing project snapshot or patch writer")
	}
	return withTree(ctx, workspacePath, limits{MaxWorkspaceBytes, MaxWorkspaceEntries}, func(t *tree) error {
		t.skipped = nil
		if err := t.walk("."); err != nil {
			return err
		}
		// A directory can still contain excluded files in the checkout.
		// Git can accept --check and then delete tracked children before
		// failing to replace that nonempty directory. Check every imported
		// directory, including implicit parents, before emitting any hunk.
		for _, name := range s.manifest.Directories {
			if info, ok := t.entries[name]; ok && !info.IsDir() {
				return errors.New("directory replaced by file")
			}
		}
		// Only retain the metadata of the drained workspace. Read and emit
		// one file at a time, in lexical order, with a single bounded buffer.
		names := make(map[string]bool, len(s.files))
		for name := range s.files {
			names[name] = true
		}
		for name, info := range t.entries {
			if info.IsDir() {
				if names[name] {
					return errors.New("file replaced by directory")
				}
				continue
			}
			if !names[name] && !s.allowAddition(name) {
				return errors.New("addition outside selected subtrees")
			}
			names[name] = true
		}
		out := bufio.NewWriterSize(&patchWriter{ctx, w, encoded}, 64<<10)
		for _, name := range slices.Sorted(maps.Keys(names)) {
			if err := ctx.Err(); err != nil {
				return err
			}
			before, existed := s.files[name]
			info, remains := t.entries[name]
			var after []byte
			if remains {
				if info.Size() > changed.bytes+int64(len(before)) {
					return errors.New("changed byte limit exceeded")
				}
				var err error
				after, err = t.readFile(name)
				if err != nil {
					return err
				}
				if existed && bytes.Equal(before, after) {
					continue
				}
			}
			if !isText(before) || !isText(after) {
				return errors.New("unsupported binary or non-UTF-8 change")
			}
			if changed.entries == 0 {
				return errors.New("changed file limit exceeded")
			}
			changed.entries--
			if err := writeFile(out, name, before, after, !existed, !remains, s.executable[name], &changed); err != nil {
				return err
			}
		}
		return out.Flush()
	})
}

func (s *Snapshot) allowAddition(name string) bool {
	for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
		if s.dirs[dir] {
			return true
		}
	}
	return false
}

func isText(b []byte) bool { return !bytes.Contains(b, []byte{0}) && utf8.Valid(b) }

type patchWriter struct {
	ctx  context.Context
	w    io.Writer
	left int64
}

func (p *patchWriter) Write(b []byte) (int, error) {
	if err := p.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(b)) > p.left {
		return 0, errors.New("encoded patch limit exceeded")
	}
	n, err := p.w.Write(b)
	p.left -= int64(n)
	return n, err
}

func firstLine(b []byte) int {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return i + 1
	}
	return len(b)
}

func lastLine(b []byte) int {
	return bytes.LastIndexByte(bytes.TrimSuffix(b, []byte{'\n'}), '\n') + 1
}

func lines(b []byte) int {
	count := bytes.Count(b, []byte{'\n'})
	if len(b) > 0 && b[len(b)-1] != '\n' {
		count++
	}
	return count
}

// Use one hunk with up to three lines of surrounding context on each
// side. No unbounded edit graph or per-line index is needed for large files.
func commonLines(a, b []byte) (prefix, suffix int) {
	for len(a) > 0 && len(b) > 0 {
		i, j := firstLine(a), firstLine(b)
		if !bytes.Equal(a[:i], b[:j]) {
			break
		}
		prefix += i
		a, b = a[i:], b[j:]
	}
	for len(a) > 0 && len(b) > 0 {
		i, j := lastLine(a), lastLine(b)
		if !bytes.Equal(a[i:], b[j:]) {
			break
		}
		suffix += len(a) - i
		a, b = a[:i], b[:j]
	}
	return prefix, suffix
}

func writeFile(out *bufio.Writer, name string, a, b []byte, added, deleted, executable bool, changed *limits) error {
	prefix, suffix := commonLines(a, b)
	removed, inserted := a[prefix:len(a)-suffix], b[prefix:len(b)-suffix]
	changed.bytes -= int64(len(removed) + len(inserted))
	if changed.bytes < 0 {
		return errors.New("changed byte limit exceeded")
	}

	oldPath, newPath := strconv.Quote("a/"+name), strconv.Quote("b/"+name)
	fmt.Fprintf(out, "diff --git %s %s\n", oldPath, newPath)
	if added {
		oldPath = "/dev/null"
		out.WriteString("new file mode 100644\n")
	}
	if deleted {
		newPath = "/dev/null"
		mode := "100644"
		if executable {
			mode = "100755"
		}
		fmt.Fprintf(out, "deleted file mode %s\n", mode)
	}
	if len(a)+len(b) == 0 {
		return out.Flush() // Git records empty file changes by mode alone.
	}
	start, end := prefix, len(a)-suffix
	for range 3 {
		start = lastLine(a[:start])
		end += firstLine(a[end:])
	}
	head, tail := a[start:prefix], a[len(a)-suffix:end]
	contextLines := lines(head) + lines(tail)
	oldCount, newCount := lines(removed)+contextLines, lines(inserted)+contextLines
	oldStart := lines(a[:start]) + 1
	newStart := oldStart
	if oldCount == 0 {
		oldStart--
	}
	if newCount == 0 {
		newStart--
	}
	fmt.Fprintf(out, "--- %s\n+++ %s\n@@ -%d,%d +%d,%d @@\n", oldPath, newPath, oldStart, oldCount, newStart, newCount)
	for i, block := range [][]byte{head, removed, inserted, tail} {
		for line := range bytes.Lines(block) {
			if err := out.WriteByte(" -+ "[i]); err != nil {
				return err
			}
			if _, err := out.Write(line); err != nil {
				return err
			}
			if line[len(line)-1] != '\n' {
				out.WriteString("\n\\ No newline at end of file\n")
			}
		}
	}
	return out.Flush()
}
