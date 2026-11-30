package console

import (
	"math"
	"strings"
	"testing"
)

// TestStackChartGaps: blank points split the bands (no interpolation
// across them), and a point standing alone is still drawn.
func TestStackChartGaps(t *testing.T) {
	nan := math.NaN()
	layers := [][]float64{
		{1, 2, nan, 3, nan, 4, 5},
		{1, 1, nan, 1, nan, 1, 1},
	}
	svg := string(stackChart{W: 720, H: 200, Layers: layers, Classes: []string{"s-real", "s-walled"}}.render())
	// Three runs (0–1, 3 alone, 5–6) × two layers.
	if n := strings.Count(svg, "<polygon"); n != 6 {
		t.Fatalf("polygons = %d, want 6:\n%s", n, svg)
	}
	if strings.Count(svg, `class="s-walled"`) != 3 {
		t.Fatalf("walled band not split at the gaps:\n%s", svg)
	}
	share := string(stackChart{W: 720, H: 200, Layers: layers, Classes: []string{"s-real", "s-walled"}, Percent: true}.render())
	if !strings.Contains(share, ">100%</text>") || !strings.Contains(share, ">25%</text>") {
		t.Fatalf("share axis missing:\n%s", share)
	}
	if one := (stackChart{W: 720, H: 200, Layers: [][]float64{{1}}, Classes: []string{"s-real"}}).render(); one != "" {
		t.Fatal("a single point drew a chart")
	}
}
