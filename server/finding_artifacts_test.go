package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestFindingArtifactsAPI(t *testing.T) {
	s, token := newCFTestServer(t)
	m := s.m
	task, err := m.CreateTask("artifact api", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	nodeID, _ := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "xss"}, 5, "confirmed", "worker", nil)
	findingID, err := m.pg.AddFinding(taskID, nodeID, "xss", "Stored XSS", db.SeverityHigh, "xss", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(findingID)
	base := "/api/findings/" + strconv.FormatInt(findingID, 10) + "/artifacts"

	// Unauthenticated -> 401.
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status=%d", rec.Code)
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	// JSON inline content.
	rec = do(http.MethodPost, base, `{"kind":"dom","mime":"text/html","filename":"dom.html","note":"snapshot","content":"<html><body>hi</body></html>"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("JSON POST status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		Artifact db.FindingArtifact `json:"artifact"`
		Created  bool               `json:"created"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || !created.Created || created.Artifact.ID == 0 || created.Artifact.Kind != "dom" || created.Artifact.Filename != "dom.html" {
		t.Fatalf("JSON POST body=%s err=%v", rec.Body.String(), err)
	}
	domID := created.Artifact.ID
	// Identical content dedupes with 200.
	rec = do(http.MethodPost, base, `{"kind":"dom","mime":"text/html","filename":"dom.html","content":"<html><body>hi</body></html>"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"created":false`) {
		t.Fatalf("dedupe POST status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Multipart upload of a PNG.
	png := []byte("\x89PNG\r\n\x1a\nfake-png-body")
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("kind", "screenshot")
	_ = mw.WriteField("note", "login page proof")
	fw, _ := mw.CreateFormFile("file", "shot.png")
	_, _ = fw.Write(png)
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, base, &mp)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("multipart POST status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.Artifact.Mime != "image/png" || created.Artifact.SizeBytes != int64(len(png)) || created.Artifact.Kind != "screenshot" {
		t.Fatalf("multipart body=%s err=%v", rec.Body.String(), err)
	}
	pngID := created.Artifact.ID

	// Validation errors.
	for _, body := range []string{
		`{"kind":"bogus","mime":"image/png","content":"x"}`,
		`{"kind":"screenshot","mime":"application/zip","content":"x"}`,
		`not json`,
	} {
		if rec := do(http.MethodPost, base, body); rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s status=%d body=%s", body, rec.Code, rec.Body.String())
		}
	}

	// List.
	rec = do(http.MethodGet, base, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var list struct {
		Artifacts []db.FindingArtifact `json:"artifacts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Artifacts) != 2 {
		t.Fatalf("list = %s err=%v", rec.Body.String(), err)
	}

	// Raw download: PNG bytes, mime, nosniff.
	rec = do(http.MethodGet, base+"/"+strconv.FormatInt(pngID, 10), "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" || rec.Header().Get("X-Content-Type-Options") != "nosniff" || !bytes.Equal(rec.Body.Bytes(), png) {
		t.Fatalf("download png status=%d headers=%v body=%q", rec.Code, rec.Header(), rec.Body.String())
	}
	// HTML snapshot is served with a sandbox CSP.
	rec = do(http.MethodGet, base+"/"+strconv.FormatInt(domID, 10), "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), "inline") || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("download dom status=%d headers=%v", rec.Code, rec.Header())
	}
	if rec := do(http.MethodGet, base+"/999999", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing artifact status=%d", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/findings/999999/artifacts", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing finding status=%d", rec.Code)
	}
	// Detail endpoint includes artifact ids in JSON.
	rec = do(http.MethodGet, "/api/exploration/findings/"+strconv.FormatInt(findingID, 10), "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"artifacts":[`) || !strings.Contains(rec.Body.String(), `"filename":"shot.png"`) {
		t.Fatalf("finding detail missing artifacts: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Task report renders the artifacts line.
	rec = do(http.MethodGet, "/api/report?task="+task.ID, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "- **Artifacts**:") || !strings.Contains(rec.Body.String(), "screenshot (image/png") || !strings.Contains(rec.Body.String(), "dom (text/html") {
		t.Fatalf("report missing artifacts: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAttachFindingEvidenceTool(t *testing.T) {
	s, _ := newCFTestServer(t)
	m := s.m
	task, err := m.CreateTask("attach tool", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	nodeID, _ := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "xss"}, 5, "confirmed", "worker", nil)
	findingID, err := m.pg.AddFinding(taskID, nodeID, "xss", "Stored XSS", db.SeverityHigh, "xss", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(findingID)

	otherTask, err := m.CreateTask("other attach", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherTaskID, _ := strconv.ParseInt(otherTask.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(otherTaskID) }()

	work := filepath.Join(m.dir, "tasks", strconv.FormatInt(taskID, 10))
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "shot.png"), []byte("inside-workspace"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.png")
	if err := os.WriteFile(outside, []byte("outside-workspace"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(work, "escape.png")); err != nil {
		t.Fatal(err)
	}

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	tool := s.toolAttachFindingEvidence()
	call := func(c context.Context, body string) (bool, string) {
		res, err := tool.Call(c, json.RawMessage(body), nil)
		if err != nil {
			return true, err.Error()
		}
		return res.IsError, res.Flatten()
	}
	fid := strconv.FormatInt(findingID, 10)

	// Relative workspace path + inferred mime.
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot","path":"shot.png","note":"proof"}`); isErr || !strings.Contains(text, `"created":true`) {
		t.Fatalf("attach path: isErr=%v %s", isErr, text)
	}
	// Duplicate is idempotent.
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot","path":"shot.png"}`); isErr || !strings.Contains(text, `"already_bound":true`) {
		t.Fatalf("attach dedupe: isErr=%v %s", isErr, text)
	}
	// Absolute path inside the workspace is accepted.
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot","path":"`+filepath.Join(work, "shot.png")+`"}`); isErr {
		t.Fatalf("absolute inside path: %s", text)
	}
	// Escapes: relative traversal, absolute outside, symlink out of workspace.
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot","path":"../outside.png"}`); !isErr {
		t.Fatalf("traversal accepted: %s", text)
	}
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot","path":"`+outside+`"}`); !isErr {
		t.Fatalf("absolute outside accepted: %s", text)
	}
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot","path":"escape.png"}`); !isErr {
		t.Fatalf("symlink escape accepted: %s", text)
	}
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot","path":"missing.png"}`); !isErr {
		t.Fatalf("missing file accepted: %s", text)
	}
	// Inline text content and base64 binary content.
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"console","content":"TypeError: x","filename":"console.txt"}`); isErr || !strings.Contains(text, `"mime":"text/plain"`) {
		t.Fatalf("inline content: isErr=%v %s", isErr, text)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\nother-png"))
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot","mime":"image/png","content_base64":"`+b64+`","filename":"b.png"}`); isErr || !strings.Contains(text, `"created":true`) {
		t.Fatalf("inline base64: isErr=%v %s", isErr, text)
	}
	// Exactly one source; valid kind; inferable mime.
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot","path":"shot.png","content":"x"}`); !isErr {
		t.Fatalf("two sources accepted: %s", text)
	}
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"screenshot"}`); !isErr {
		t.Fatalf("no source accepted: %s", text)
	}
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"bogus","content":"x"}`); !isErr {
		t.Fatalf("bad kind accepted: %s", text)
	}
	if isErr, text := call(ctx, `{"finding_id":`+fid+`,"kind":"other","content":"x","filename":"x.bin"}`); !isErr {
		t.Fatalf("unknown extension without mime accepted: %s", text)
	}
	// Cross-task: another task's run cannot attach to this finding.
	otherCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: otherTaskID})
	if isErr, text := call(otherCtx, `{"finding_id":`+fid+`,"kind":"screenshot","path":"shot.png"}`); !isErr {
		t.Fatalf("cross-task attach accepted: %s", text)
	}
	// Unknown finding.
	if isErr, text := call(ctx, `{"finding_id":999999,"kind":"other","content":"x"}`); !isErr {
		t.Fatalf("unknown finding accepted: %s", text)
	}
	rows, err := m.pg.ListFindingArtifacts(findingID)
	if err != nil || len(rows) != 3 {
		t.Fatalf("stored artifacts = %+v err=%v", rows, err)
	}
	byNode, err := m.pg.FindingArtifactsByNodeID(taskID)
	if err != nil || len(byNode[nodeID]) != 3 {
		t.Fatalf("artifacts by node = %+v err=%v", byNode, err)
	}
}
