package server

import (
	"math"
	"strings"
)

// CVSS 3.1 base score computation (FIRST CVSS v3.1 specification, section 7.1).
// Only the base metric group is scored; temporal and environmental groups are
// accepted in the vector and ignored, as is the version prefix.

type cvssMetrics struct {
	AV, AC, PR, UI, S, C, I, A string
}

// ParseCVSS31 validates a CVSS 3.1 vector string and returns its base score.
func ParseCVSS31(vector string) (score float64, ok bool) {
	v := strings.TrimSpace(vector)
	v = strings.TrimPrefix(v, "CVSS:3.1/")
	v = strings.TrimPrefix(v, "CVSS:3.0/")
	if v == "" || strings.Contains(v, "CVSS:") {
		return 0, false
	}
	var m cvssMetrics
	seen := map[string]bool{}
	for _, part := range strings.Split(v, "/") {
		if part == "" {
			continue
		}
		k, val, found := strings.Cut(part, ":")
		if !found || seen[k] {
			return 0, false
		}
		seen[k] = true
		switch k {
		case "AV":
			m.AV = val
		case "AC":
			m.AC = val
		case "PR":
			m.PR = val
		case "UI":
			m.UI = val
		case "S":
			m.S = val
		case "C":
			m.C = val
		case "I":
			m.I = val
		case "A":
			m.A = val
		case "E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA":
			// temporal/environmental: accepted, not scored
		default:
			return 0, false
		}
	}
	if m.AV == "" || m.AC == "" || m.PR == "" || m.UI == "" || m.S == "" || m.C == "" || m.I == "" || m.A == "" {
		return 0, false
	}
	ws := func(v string, table map[string]float64) (float64, bool) {
		f, ok := table[v]
		return f, ok
	}
	av, ok := ws(m.AV, map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if !ok {
		return 0, false
	}
	ac, ok := ws(m.AC, map[string]float64{"L": 0.77, "H": 0.44})
	if !ok {
		return 0, false
	}
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if m.S == "C" {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	if m.S != "U" && m.S != "C" {
		return 0, false
	}
	pr, ok := ws(m.PR, prTable)
	if !ok {
		return 0, false
	}
	ui, ok := ws(m.UI, map[string]float64{"N": 0.85, "R": 0.62})
	if !ok {
		return 0, false
	}
	impactTable := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, ok := ws(m.C, impactTable)
	if !ok {
		return 0, false
	}
	i, ok := ws(m.I, impactTable)
	if !ok {
		return 0, false
	}
	a, ok := ws(m.A, impactTable)
	if !ok {
		return 0, false
	}
	iscBase := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if m.S == "U" {
		impact = 6.42 * iscBase
	} else {
		impact = 7.52*(iscBase-0.029) - 3.25*math.Pow(iscBase-0.02, 15)
	}
	exploitability := 8.22 * av * ac * pr * ui
	var base float64
	if impact <= 0 {
		base = 0 // zero impact → zero score
	} else if m.S == "U" {
		base = roundup(minf(impact+exploitability, 10))
	} else {
		base = roundup(minf(1.08*(impact+exploitability), 10))
	}
	return base, true
}

// CVSSSeverityName maps a base score to its qualitative severity (v3.1 table).
func CVSSSeverityName(score float64) string {
	switch {
	case score == 0:
		return "none"
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	default:
		return "critical"
	}
}

func roundup(v float64) float64 {
	// CVSS v3.1: round up to one decimal via the "floating point arithmetic
	// representation" rule: intInput = round(v*100000); if < 10000 return 0.
	n := int64(v*100000 + 0.5)
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64((n/10000)+1) / 10.0
}

func minf(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
