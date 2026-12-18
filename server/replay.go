package server

import (
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/report"
)

const replayReqBodyCap = 64 << 10

// getFindingReplayScript serves GET /api/findings/{id}/replay.sh: a bash
// script reproducing the finding's bound HTTP traffic. Secrets are redacted
// unless ?include_secrets=1; destructive steps are omitted unless
// ?include_destructive=1.
func (s *Server) getFindingReplayScript(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	tr, err := s.m.pg.GetFindingTraffic(r.Context(), id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	store := s.evidenceStore()
	inputs := make([]report.ReplayInput, 0, len(tr.Bindings))
	for _, b := range tr.Bindings {
		in := report.ReplayInput{Binding: b}
		if bodyFile, _, err := store.OpenBody(b.Snapshot, "request"); err == nil {
			data, rerr := io.ReadAll(io.LimitReader(bodyFile, replayReqBodyCap+1))
			_ = bodyFile.Close()
			if rerr == nil {
				if len(data) > replayReqBodyCap {
					in.Truncated = true
					data = data[:replayReqBodyCap]
				}
				in.ReqBody = data
			}
		}
		inputs = append(inputs, in)
	}
	q := r.URL.Query()
	opts := report.ReplayOptions{
		IncludeSecrets:     q.Get("include_secrets") == "1" || q.Get("include_secrets") == "true",
		IncludeDestructive: q.Get("include_destructive") == "1" || q.Get("include_destructive") == "true",
	}
	res := report.GenerateReplayScript(f, inputs, time.Now(), opts)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Disposition", "attachment; filename=\"replay-"+strconv.FormatInt(id, 10)+".sh\"")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, res.Script)
}
