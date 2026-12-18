package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Artifact caps: per artifact and per task (all findings of the task).
const (
	MaxArtifactBytes     = 5 << 20
	MaxTaskArtifactBytes = 50 << 20
)

var (
	ErrArtifactTooLarge  = errors.New("artifact exceeds the 5 MB per-artifact limit")
	ErrArtifactTaskQuota = errors.New("task artifact storage quota (50 MB) exceeded")
	ErrArtifactKind      = errors.New("unsupported artifact kind")
	ErrArtifactMime      = errors.New("unsupported artifact mime type")
)

var artifactKinds = map[string]bool{
	"screenshot": true, "dom": true, "console": true, "trace": true, "replay_script": true, "gate_report": true, "other": true,
}

var artifactMimes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/webp": true,
	"text/html": true, "application/json": true, "text/plain": true,
	"application/xml": true, "text/xml": true,
}

// NormalizeArtifactKind validates and lowercases an artifact kind.
func NormalizeArtifactKind(kind string) (string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "evidence" {
		kind = "screenshot"
	}
	if !artifactKinds[kind] {
		return "", fmt.Errorf("%w %q: must be screenshot, dom, console, trace, replay_script, gate_report or other", ErrArtifactKind, kind)
	}
	return kind, nil
}

// NormalizeArtifactMime validates a mime against the artifact allowlist and
// returns the canonical value (charset kept for text types only).
func NormalizeArtifactMime(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: mime is required", ErrArtifactMime)
	}
	base, params, err := mime.ParseMediaType(raw)
	if err != nil {
		return "", fmt.Errorf("%w %q", ErrArtifactMime, raw)
	}
	base = strings.ToLower(base)
	if !artifactMimes[base] {
		return "", fmt.Errorf("%w %q: allowed are png, jpeg, webp, html, json, plain text, xml", ErrArtifactMime, base)
	}
	if strings.HasPrefix(base, "text/") || base == "application/json" || base == "application/xml" {
		if cs := strings.ToLower(strings.TrimSpace(params["charset"])); cs != "" && len(cs) <= 32 {
			return base + "; charset=" + cs, nil
		}
	}
	return base, nil
}

// ArtifactMimeFromFilename derives a canonical mime from a file extension.
func ArtifactMimeFromFilename(name string) (string, error) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png":
		return "image/png", nil
	case ".jpg", ".jpeg":
		return "image/jpeg", nil
	case ".webp":
		return "image/webp", nil
	case ".html", ".htm":
		return "text/html", nil
	case ".json", ".jsonl":
		if strings.HasSuffix(strings.ToLower(name), ".jsonl") {
			return "text/plain", nil
		}
		return "application/json", nil
	case ".xml":
		return "application/xml", nil
	case ".txt", ".log", ".har", ".md":
		return "text/plain", nil
	}
	return "", fmt.Errorf("%w: cannot infer mime from %q; pass mime explicitly", ErrArtifactMime, filepath.Ext(name))
}

// SanitizeArtifactFilename keeps a display filename safe and short.
func SanitizeArtifactFilename(name string) string {
	name = filepath.Base(strings.ReplaceAll(strings.TrimSpace(name), "\\", "/"))
	if name == "." || name == "/" || name == ".." {
		name = ""
	}
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\'' || r == ';' {
			return '_'
		}
		return r
	}, name)
	if len([]rune(name)) > 160 {
		name = string([]rune(name)[:160])
	}
	return name
}

func artifactPath(dir, hash string) (string, error) {
	if len(hash) != 64 {
		return "", errors.New("invalid artifact hash")
	}
	if _, err := hex.DecodeString(hash); err != nil || strings.ToLower(hash) != hash {
		return "", errors.New("invalid artifact hash")
	}
	return filepath.Join(dir, "artifacts", hash[:2], hash+".bin"), nil
}

// PutArtifact stores a finding artifact blob and its metadata row. Content is
// hashed (sha256) and deduplicated per finding: re-attaching identical bytes
// returns the existing row with created=false. Enforces a 5 MB per-artifact
// cap and a 50 MB per-task quota.
func (s *Store) PutArtifact(ctx context.Context, taskID, findingID int64, kind, mimeType, filename, note string, r io.Reader) (*db.FindingArtifact, bool, error) {
	if taskID <= 0 || findingID <= 0 {
		return nil, false, errors.New("task_id and finding_id are required")
	}
	kind, err := NormalizeArtifactKind(kind)
	if err != nil {
		return nil, false, err
	}
	mimeType, err = NormalizeArtifactMime(mimeType)
	if err != nil {
		return nil, false, err
	}
	filename = SanitizeArtifactFilename(filename)
	note = strings.TrimSpace(note)
	if len([]rune(note)) > 1000 {
		note = string([]rune(note)[:1000])
	}
	stage := filepath.Join(s.Dir, "artifacts", ".staging")
	if err = os.MkdirAll(stage, 0o700); err != nil {
		return nil, false, err
	}
	f, err := os.CreateTemp(stage, "artifact-")
	if err != nil {
		return nil, false, err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, MaxArtifactBytes+1))
	if err != nil {
		return nil, false, err
	}
	if n > MaxArtifactBytes {
		return nil, false, ErrArtifactTooLarge
	}
	if err = f.Sync(); err != nil {
		return nil, false, err
	}
	if err = f.Close(); err != nil {
		return nil, false, err
	}
	hash := hex.EncodeToString(h.Sum(nil))

	// Deduplicate before quota accounting: identical content already stored
	// for this finding costs nothing.
	if existing, err := s.DB.FindingArtifactBySHA(ctx, findingID, hash); err != nil {
		return nil, false, err
	} else if existing != nil {
		if (existing.Filename == "" && filename != "") || (existing.Note == "" && note != "") {
			if merged, created, err := s.DB.AddFindingArtifact(ctx, db.FindingArtifact{
				FindingID: findingID, TaskID: taskID, Kind: existing.Kind, Mime: existing.Mime,
				Filename: filename, SizeBytes: existing.SizeBytes, SHA256: hash, Note: note,
			}); err == nil {
				return &merged, created, nil
			}
		}
		return existing, false, nil
	}

	used, err := s.DB.FindingArtifactBytesByTask(taskID)
	if err != nil {
		return nil, false, err
	}
	if used+n > MaxTaskArtifactBytes {
		return nil, false, ErrArtifactTaskQuota
	}
	path, err := artifactPath(s.Dir, hash)
	if err != nil {
		return nil, false, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	if _, statErr := os.Stat(path); statErr == nil {
		if err = verifyFile(path, hash, n); err != nil {
			return nil, false, err
		}
		now := time.Now()
		if err = os.Chtimes(path, now, now); err != nil {
			return nil, false, err
		}
	} else if !os.IsNotExist(statErr) {
		return nil, false, statErr
	} else if err = os.Rename(f.Name(), path); err != nil {
		return nil, false, err
	}
	saved, created, err := s.DB.AddFindingArtifact(ctx, db.FindingArtifact{
		FindingID: findingID, TaskID: taskID, Kind: kind, Mime: mimeType, Filename: filename,
		SizeBytes: n, SHA256: hash, Note: note,
	})
	if err != nil {
		return nil, false, err
	}
	return &saved, created, nil
}

// OpenArtifact opens an artifact blob after verifying its size and sha256.
func (s *Store) OpenArtifact(a db.FindingArtifact) (*os.File, int64, error) {
	path, err := artifactPath(s.Dir, a.SHA256)
	if err != nil {
		return nil, 0, err
	}
	if err = verifyFile(path, a.SHA256, a.SizeBytes); err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	return f, a.SizeBytes, err
}
