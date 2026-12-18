package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/server/perm"
	actool "github.com/Autumn-27/norma/tool"
)

const findingArtifactMaxBody = evidence.MaxArtifactBytes*2 + 64<<10

func (s *Server) registerFindingArtifacts(mux *apiMux) {
	s.handle(mux, "GET /api/findings/{id}/artifacts", perm.Authenticated, s.listFindingArtifacts)
	s.handle(mux, "POST /api/findings/{id}/artifacts", perm.Authenticated, s.postFindingArtifact)
	s.handle(mux, "GET /api/findings/{id}/artifacts/{aid}", perm.Authenticated, s.getFindingArtifact)
}

func artifactWriteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, evidence.ErrArtifactTooLarge), errors.Is(err, evidence.ErrArtifactTaskQuota):
		writeErr(w, 413, err.Error())
	case errors.Is(err, evidence.ErrArtifactKind), errors.Is(err, evidence.ErrArtifactMime):
		writeErr(w, 400, err.Error())
	default:
		writeErr(w, 500, err.Error())
	}
}

func (s *Server) listFindingArtifacts(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	items, err := s.m.pg.ListFindingArtifacts(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"artifacts": items})
}

func (s *Server) postFindingArtifact(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil || f.TaskID == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, findingArtifactMaxBody)
	var (
		kind, mimeType, filename, note string
		body                           io.Reader
	)
	ct := r.Header.Get("Content-Type")
	if mediaType, _, _ := mime.ParseMediaType(ct); mediaType == "multipart/form-data" {
		if err := r.ParseMultipartForm(evidence.MaxArtifactBytes + 1<<20); err != nil {
			artifactWriteError(w, err)
			return
		}
		kind = r.FormValue("kind")
		mimeType = r.FormValue("mime")
		filename = r.FormValue("filename")
		note = r.FormValue("note")
		file, header, err := r.FormFile("file")
		if err != nil {
			writeErr(w, 400, "multipart field 'file' is required")
			return
		}
		defer file.Close()
		if filename == "" && header != nil {
			filename = header.Filename
		}
		if header != nil && (mimeType == "" || mimeType == "application/octet-stream") {
			if ct := header.Header.Get("Content-Type"); ct != "" && ct != "application/octet-stream" {
				mimeType = ct
			} else if filename != "" {
				if inferred, inferErr := evidence.ArtifactMimeFromFilename(filename); inferErr == nil {
					mimeType = inferred
				}
			}
		}
		if mimeType == "" && header != nil {
			mimeType = header.Header.Get("Content-Type")
		}
		body = file
	} else {
		var req struct {
			Kind          string `json:"kind"`
			Mime          string `json:"mime"`
			Filename      string `json:"filename"`
			Note          string `json:"note"`
			Content       string `json:"content"`
			ContentBase64 string `json:"content_base64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, 400, "invalid body")
			return
		}
		kind, mimeType, filename, note = req.Kind, req.Mime, req.Filename, req.Note
		if req.ContentBase64 != "" {
			data, err := base64.StdEncoding.DecodeString(req.ContentBase64)
			if err != nil {
				writeErr(w, 400, "content_base64 is not valid base64")
				return
			}
			body = bytes.NewReader(data)
		} else {
			body = strings.NewReader(req.Content)
		}
	}
	art, created, err := s.evidenceStore().PutArtifact(r.Context(), *f.TaskID, id, kind, mimeType, filename, note, body)
	if err != nil {
		artifactWriteError(w, err)
		return
	}
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, map[string]any{"artifact": art, "created": created})
}

func (s *Server) getFindingArtifact(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, 400, "invalid artifact id")
		return
	}
	art, err := s.m.pg.GetFindingArtifact(id, aid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if art == nil {
		writeErr(w, 404, "artifact not found")
		return
	}
	file, size, err := s.evidenceStore().OpenArtifact(*art)
	if err != nil {
		writeErr(w, 500, "artifact blob unavailable: "+err.Error())
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", art.Mime)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
	if strings.HasPrefix(art.Mime, "text/html") || strings.HasPrefix(art.Mime, "image/svg") || strings.HasPrefix(art.Mime, "application/xml") || strings.HasPrefix(art.Mime, "text/xml") {
		// Artifact content is untrusted target data: render it in a sandboxed
		// opaque origin so a DOM snapshot cannot script the ARTEX origin.
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'")
	}
	disposition := "inline"
	if r.URL.Query().Get("download") == "1" {
		disposition = "attachment"
	}
	name := art.Filename
	if name == "" {
		name = fmt.Sprintf("artifact-%d", art.ID)
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": name}))
	http.ServeContent(w, r, name, art.CreatedAt, io.NewSectionReader(file, 0, size))
}

// toolAttachFindingEvidence attaches a screenshot, DOM snapshot, console log,
// trace or replay script to a finding as supporting evidence. File paths are
// confined to the finding's task workspace; small text/binary content can be
// passed inline instead.
func (s *Server) toolAttachFindingEvidence() actool.CoreTool {
	return wrTool("attach_finding_evidence",
		"Attach a visual/browser evidence artifact (screenshot, DOM snapshot, console log, trace, replay script) to a finding as supporting evidence. finding_id is the standalone finding record ID (from list_task_findings / get_task_node_detail), not an exploration node ID. Provide 'path' relative to the task workspace (e.g. shot.png in your working directory) or inline 'content' (text, <= 5 MB) / 'content_base64' (binary). mime must be one of image/png, image/jpeg, image/webp, text/html, application/json, text/plain, application/xml, text/xml; it is inferred from the filename extension when omitted for a path. Limits: 5 MB per artifact, 50 MB per task, identical content is deduplicated. Artifacts render as an 'Artifacts' line in the report and never change verification status by themselves: still bind the HTTP traffic as primary evidence.",
		objSchema(map[string]any{
			"finding_id":     strParam("standalone finding record ID"),
			"kind":           map[string]any{"type": "string", "enum": []string{"screenshot", "dom", "console", "trace", "replay_script", "other"}, "description": "artifact kind"},
			"path":           strParam("optional: file path inside the task workspace (relative or absolute within it)"),
			"content":        strParam("optional: inline text content (small text artifacts)"),
			"content_base64": strParam("optional: inline base64 content (binary artifacts)"),
			"mime":           strParam("optional: mime type; inferred from the file extension for paths"),
			"filename":       strParam("optional: display filename (defaults to the path base name)"),
			"note":           strParam("optional: what the artifact shows (max 1000 chars)"),
		}, "finding_id", "kind"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				FindingID     json.RawMessage `json:"finding_id"`
				Kind          string          `json:"kind"`
				Path          string          `json:"path"`
				Content       string          `json:"content"`
				ContentBase64 string          `json:"content_base64"`
				Mime          string          `json:"mime"`
				Filename      string          `json:"filename"`
				Note          string          `json:"note"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf("invalid attach_finding_evidence arguments: " + err.Error()), nil
			}
			findingID := parseProfileID(args.FindingID)
			if findingID <= 0 {
				return actool.Errorf("finding_id is required and must be the standalone finding record ID"), nil
			}
			f, err := s.m.pg.GetFinding(findingID)
			if err != nil {
				return actool.Errorf("load finding: " + err.Error()), nil
			}
			if f == nil || f.TaskID == nil {
				return actool.Errorf(fmt.Sprintf("finding_id=%d not found", findingID)), nil
			}
			if err := s.agentFindingTrafficAccess(ctx, findingID, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := s.findingReportWritableByCaller(ctx, f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID := *f.TaskID
			kind, err := evidence.NormalizeArtifactKind(args.Kind)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var (
				body     io.Reader
				filename = strings.TrimSpace(args.Filename)
				closed   func()
			)
			sources := 0
			if strings.TrimSpace(args.Path) != "" {
				sources++
			}
			if args.Content != "" {
				sources++
			}
			if args.ContentBase64 != "" {
				sources++
			}
			if sources != 1 {
				return actool.Errorf("provide exactly one of path, content or content_base64"), nil
			}
			if args.Path != "" {
				root := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10))
				rel := strings.TrimSpace(args.Path)
				if filepath.IsAbs(rel) {
					absRoot, absErr := filepath.Abs(root)
					if absErr != nil {
						return actool.Errorf("resolve task workspace: " + absErr.Error()), nil
					}
					r, relErr := filepath.Rel(absRoot, filepath.Clean(rel))
					if relErr != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
						return actool.Errorf("path escapes the task workspace; pass a path inside the task working directory"), nil
					}
					rel = r
				}
				if _, statErr := os.Stat(root); statErr != nil {
					return actool.Errorf("task workspace is not available"), nil
				}
				cp, err := resolveWithinRoot(root, rel, false)
				if err != nil {
					return actool.Errorf("path escapes the task workspace or is invalid"), nil
				}
				if !cp.exists {
					return actool.Errorf("artifact file not found in the task workspace: " + rel), nil
				}
				info, err := os.Stat(cp.realPath)
				if err != nil || !info.Mode().IsRegular() {
					return actool.Errorf("artifact path is not a regular file"), nil
				}
				if info.Size() > evidence.MaxArtifactBytes {
					return actool.Errorf(evidence.ErrArtifactTooLarge.Error()), nil
				}
				file, err := os.Open(cp.realPath)
				if err != nil {
					return actool.Errorf("open artifact file: " + err.Error()), nil
				}
				closed = func() { file.Close() }
				body = file
				if filename == "" {
					filename = filepath.Base(rel)
				}
			} else if args.ContentBase64 != "" {
				data, err := base64.StdEncoding.DecodeString(args.ContentBase64)
				if err != nil {
					return actool.Errorf("content_base64 is not valid base64"), nil
				}
				body = bytes.NewReader(data)
			} else {
				body = strings.NewReader(args.Content)
			}
			if closed != nil {
				defer closed()
			}
			mimeType := strings.TrimSpace(args.Mime)
			if mimeType == "" {
				if filename != "" {
					mimeType, err = evidence.ArtifactMimeFromFilename(filename)
				} else if args.ContentBase64 == "" {
					mimeType = "text/plain"
				}
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			art, created, err := s.evidenceStore().PutArtifact(ctx, taskID, findingID, kind, mimeType, filename, args.Note, body)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"attached":      true,
				"created":       created,
				"already_bound": !created,
				"artifact":      art,
				"download_url":  fmt.Sprintf("/api/findings/%d/artifacts/%d", findingID, art.ID),
			})
		})
}

// seedFindingArtifacts registers attach_finding_evidence with default agent bindings.
func (s *Server) seedFindingArtifacts() error {
	t := s.toolAttachFindingEvidence()
	schema, _ := json.Marshal(t.InputSchema())
	if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["worker","planner","pentest","assistant"]`)); err != nil {
		return err
	}
	if reporter, _ := s.m.pg.GetAgentByKey("reporter"); reporter != nil {
		if err := s.m.pg.AddAgentToToolBinding("reporter", []string{t.Name()}); err != nil {
			log.Printf("[seed] reporter attach_finding_evidence binding: %v", err)
		}
	}
	return nil
}

var _ = db.FindingArtifact{}
