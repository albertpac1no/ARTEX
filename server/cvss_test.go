package server

import "testing"

// Vectors and scores from the FIRST CVSS v3.1 specification examples.
func TestCVSS31BaseScore(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N": 5.4,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:H": 4.9,
		"AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H":          5.5,
		"AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N":          5.3,
		"AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N":          0.0,
	}
	for v, want := range cases {
		got, ok := ParseCVSS31(v)
		if !ok {
			t.Errorf("%s: rejected", v)
			continue
		}
		if diff := got - want; diff > 0.001 || diff < -0.001 {
			t.Errorf("%s: score %.1f, want %.1f", v, got, want)
		}
	}
	if _, ok := ParseCVSS31("AV:N/AC:L"); ok {
		t.Error("incomplete vector accepted")
	}
	if _, ok := ParseCVSS31("AV:N/AC:L/PR:N/UI:N/S:X/C:N/I:N/A:N"); ok {
		t.Error("invalid S value accepted")
	}
	if _, ok := ParseCVSS31("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N/XX:5"); ok {
		t.Error("unknown metric accepted")
	}
	if s, _ := ParseCVSS31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O"); s != 9.8 {
		t.Errorf("temporal metrics must be accepted and ignored: %.1f", s)
	}
}

func TestCVSSSeverityNames(t *testing.T) {
	for score, want := range map[float64]string{0: "none", 3.9: "low", 6.9: "medium", 8.9: "high", 9.0: "critical"} {
		if got := CVSSSeverityName(score); got != want {
			t.Errorf("%.1f = %s, want %s", score, got, want)
		}
	}
}
