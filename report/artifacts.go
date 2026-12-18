package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

func humanizeBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	const units = "kMG"
	f := float64(n)
	u := -1
	for f >= 1024 && u < len(units)-1 {
		f /= 1024
		u++
	}
	if f >= 10 {
		return fmt.Sprintf("%.0f %cB", f, units[u])
	}
	return fmt.Sprintf("%.1f %cB", f, units[u])
}

func shortSHA(h string) string {
	h = strings.TrimSpace(h)
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}

// renderArtifacts writes the supporting artifact line for one finding
// (screenshot/DOM/console/trace/replay script). Artifacts are supporting
// evidence; verification stays with the bound traffic/quote.
func renderArtifacts(b *strings.Builder, arts []db.FindingArtifact) {
	if len(arts) == 0 {
		return
	}
	parts := make([]string, 0, len(arts))
	for _, a := range arts {
		desc := nz(strings.TrimSpace(a.Kind), "artifact")
		var meta []string
		if m := strings.TrimSpace(a.Mime); m != "" {
			meta = append(meta, m)
		}
		if a.SizeBytes > 0 {
			meta = append(meta, humanizeBytes(a.SizeBytes))
		}
		if h := strings.TrimSpace(a.SHA256); h != "" {
			meta = append(meta, "sha256 "+shortSHA(h))
		}
		if len(meta) > 0 {
			desc += " (" + strings.Join(meta, ", ") + ")"
		}
		if fn := strings.TrimSpace(a.Filename); fn != "" {
			desc += " `" + fn + "`"
		}
		if n := strings.TrimSpace(a.Note); n != "" {
			desc += " — " + n
		}
		parts = append(parts, desc)
	}
	fmt.Fprintf(b, "- **Artifacts**: %s\n", strings.Join(parts, "; "))
}
