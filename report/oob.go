package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// renderOOBEvidence writes the supporting OOB callback evidence line for one
// finding. The callbacks corroborate a finding; they are never presented as
// proof on their own (verification stays with the bound traffic/quote).
func renderOOBEvidence(b *strings.Builder, evs []db.FindingOOBEvidence) {
	if len(evs) == 0 {
		return
	}
	parts := make([]string, 0, len(evs))
	for _, ev := range evs {
		host := nz(strings.TrimSpace(ev.Host), "(unknown host)")
		desc := "`" + host + "`"
		var meta []string
		if p := strings.TrimSpace(ev.Protocol); p != "" {
			meta = append(meta, p)
		}
		if a := strings.TrimSpace(ev.AllocationID); a != "" {
			meta = append(meta, "allocation `"+a+"`")
		}
		if ev.ObservedAt != nil && !ev.ObservedAt.IsZero() {
			meta = append(meta, "observed "+ev.ObservedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
		}
		if len(meta) > 0 {
			desc += " (" + strings.Join(meta, ", ") + ")"
		}
		if n := strings.TrimSpace(ev.Note); n != "" {
			desc += " — " + n
		}
		parts = append(parts, desc)
	}
	fmt.Fprintf(b, "- **OOB evidence**: %s (supporting; verification unchanged by OOB alone)\n", strings.Join(parts, "; "))
}
