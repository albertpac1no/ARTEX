package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func artifactFixture(t *testing.T) (*Store, int64, int64) {
	t.Helper()
	store, in, _ := evidenceFixture(t)
	rec, err := store.Record(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	return store, in.TaskID, rec.FindingID
}

func TestPutArtifactStoreRoundTripAndDedupe(t *testing.T) {
	store, taskID, findingID := artifactFixture(t)
	ctx := context.Background()
	content := []byte("PNGDATA-screenshot-bytes")
	art, created, err := store.PutArtifact(ctx, taskID, findingID, "screenshot", "image/png; foo=bar", "../shot-1.png", "proof of XSS", bytes.NewReader(content))
	if err != nil || !created {
		t.Fatalf("put artifact: created=%v err=%v", created, err)
	}
	sum := sha256.Sum256(content)
	wantHash := hex.EncodeToString(sum[:])
	if art.SHA256 != wantHash || art.SizeBytes != int64(len(content)) || art.Kind != "screenshot" || art.Mime != "image/png" || art.Filename != "shot-1.png" || art.TaskID != taskID || art.FindingID != findingID || art.Note != "proof of XSS" {
		t.Fatalf("artifact = %+v", art)
	}
	// Dedupe: identical bytes for the same finding return the existing row without a second row.
	dup, created, err := store.PutArtifact(ctx, taskID, findingID, "screenshot", "image/png", "other.png", "another note", bytes.NewReader(content))
	if err != nil || created || dup.ID != art.ID || dup.Filename != "shot-1.png" || dup.Note != "proof of XSS" {
		t.Fatalf("dedupe = %+v created=%v err=%v", dup, created, err)
	}
	list, err := store.DB.ListFindingArtifacts(findingID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v err=%v", list, err)
	}
	byNode, err := store.DB.FindingArtifactsByNodeID(taskID)
	if err != nil || len(byNode) != 1 {
		t.Fatalf("by node = %+v err=%v", byNode, err)
	}
	f, size, err := store.OpenArtifact(*art)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := new(bytes.Buffer)
	buf.ReadFrom(f)
	if size != int64(len(content)) || !bytes.Equal(buf.Bytes(), content) {
		t.Fatalf("opened content mismatch: size=%d", size)
	}
	// Tampered blob fails verification.
	path, _ := artifactPath(store.Dir, art.SHA256)
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.OpenArtifact(*art); err == nil {
		t.Fatal("tampered blob accepted")
	}
}

func TestPutArtifactValidationAndCaps(t *testing.T) {
	store, taskID, findingID := artifactFixture(t)
	ctx := context.Background()
	small := strings.NewReader("hello")
	if _, _, err := store.PutArtifact(ctx, taskID, findingID, "bogus", "image/png", "a.png", "", small); !errors.Is(err, ErrArtifactKind) {
		t.Fatalf("kind err = %v", err)
	}
	for _, m := range []string{"", "application/zip", "image/svg+xml", "application/octet-stream", "not a mime"} {
		if _, _, err := store.PutArtifact(ctx, taskID, findingID, "other", m, "a.bin", "", strings.NewReader("x")); !errors.Is(err, ErrArtifactMime) {
			t.Errorf("mime %q err = %v", m, err)
		}
	}
	// Text mime keeps charset only.
	art, _, err := store.PutArtifact(ctx, taskID, findingID, "dom", "TEXT/HTML; charset=UTF-8", "dom.html", "", strings.NewReader("<html></html>"))
	if err != nil || art.Mime != "text/html; charset=utf-8" {
		t.Fatalf("text mime = %q err=%v", art.Mime, err)
	}
	// Per-artifact size cap (5 MB + 1 byte rejected; 5 MB accepted).
	big := make([]byte, MaxArtifactBytes+1)
	if _, _, err := store.PutArtifact(ctx, taskID, findingID, "trace", "text/plain", "big.txt", "", bytes.NewReader(big)); !errors.Is(err, ErrArtifactTooLarge) {
		t.Fatalf("too large err = %v", err)
	}
	if _, _, err := store.PutArtifact(ctx, taskID, findingID, "trace", "text/plain", "exact.txt", "", bytes.NewReader(big[:MaxArtifactBytes])); err != nil {
		t.Fatalf("exact max artifact rejected: %v", err)
	}
	// Task quota: simulate 46 MB already used, then another 5 MB exceeds 50 MB.
	_, _, err = store.DB.AddFindingArtifact(ctx, db.FindingArtifact{FindingID: findingID, TaskID: taskID, Kind: "other", Mime: "text/plain", SizeBytes: 46 << 20, SHA256: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.PutArtifact(ctx, taskID, findingID, "trace", "text/plain", "over.txt", "", strings.NewReader("tiny-over-quota")); !errors.Is(err, ErrArtifactTaskQuota) {
		t.Fatalf("quota err = %v", err)
	}
	// Extension inference.
	for name, want := range map[string]string{"a.PNG": "image/png", "b.jpeg": "image/jpeg", "c.webp": "image/webp", "d.htm": "text/html", "e.JSON": "application/json", "f.jsonl": "text/plain", "g.xml": "application/xml", "h.txt": "text/plain"} {
		if got, err := ArtifactMimeFromFilename(name); err != nil || got != want {
			t.Errorf("ArtifactMimeFromFilename(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	if _, err := ArtifactMimeFromFilename("x.bin"); err == nil {
		t.Error("unknown extension accepted")
	}
}

func TestCollectReapsOrphanArtifactBlobs(t *testing.T) {
	store, taskID, findingID := artifactFixture(t)
	ctx := context.Background()
	kept, _, err := store.PutArtifact(ctx, taskID, findingID, "screenshot", "image/png", "kept.png", "", strings.NewReader("kept-artifact"))
	if err != nil {
		t.Fatal(err)
	}
	keptPath, _ := artifactPath(store.Dir, kept.SHA256)
	orphan := strings.Repeat("b", 64)
	orphanPath, _ := artifactPath(store.Dir, orphan)
	if err := os.MkdirAll(filepath.Dir(orphanPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanPath, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(keptPath, old, old)
	_ = os.Chtimes(orphanPath, old, old)
	if err := store.Collect(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("orphan artifact blob not reaped: %v", err)
	}
	if _, err := os.Stat(keptPath); err != nil {
		t.Fatalf("referenced artifact blob removed: %v", err)
	}
}
