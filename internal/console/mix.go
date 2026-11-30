package console

// The composition curve (v1.27, zone home): the zone's requests stacked
// by what they were — reached the origin, served from cache, challenge
// round-trips, stopped at the wall, edge errors, other — hour by hour
// (48 h) or day by day (30 days), as counts (how high the flood) or as
// shares (how its make-up changed). Whatever colour rises in a surge is
// what the surge is. Hours without a composition (archived before v1.27,
// a failed query, the host asleep) are left blank — never interpolated.

import (
	"fmt"
	"html/template"
	"math"
	"strings"
	"time"

	"github.com/playwjj/flarehound/internal/chart"
	"github.com/playwjj/flarehound/internal/composition"
	"github.com/playwjj/flarehound/internal/config"
	"github.com/playwjj/flarehound/internal/report"
)

// Composition curve modes (query parameters mix= and mixby=).
const (
	mixAbs   = "abs"
	mixShare = "share"
	mixHour  = "hour"
	mixDay   = "day"
)

// MixLegend is one row of the curve's legend: the newest point's share.
type MixLegend struct {
	Row   string // composition.Row, the CSS class suffix
	Name  string
	Share string // "" when the newest point has none
}

// MixChart is the composition card of the zone home.
type MixChart struct {
	SVG      template.HTML
	Legend   []MixLegend
	Mode, By string
	Have     int    // points with a composition
	Points   int    // points in the range
	Latest   string // the newest point's label
}

// mixParams reads the curve's mode from the query, defaulting to counts by hour.
func mixParams(mode, by string) (string, string) {
	if mode != mixShare {
		mode = mixAbs
	}
	if by != mixDay {
		by = mixHour
	}
	return mode, by
}

// buildMix builds the curve; false when the archive has no composition
// in the range at all (the card is then left out).
func buildMix(a Archive, zone config.Zone, now time.Time, loc *time.Location, language, mode, by string, ticks []svgTick) (*MixChart, bool) {
	mode, by = mixParams(mode, by)
	var from, to time.Time
	if by == mixDay {
		end := time.Date(now.In(loc).Year(), now.In(loc).Month(), now.In(loc).Day(), 0, 0, 0, 0, loc).AddDate(0, 0, 1)
		from, to = end.AddDate(0, 0, -30), end
	} else {
		to = now.Truncate(time.Hour).Add(time.Hour)
		from = to.Add(-48 * time.Hour)
	}
	pts, err := a.CompositionSeries(zone.ZoneID, from, to)
	if err != nil {
		return nil, false
	}
	// Buckets: hours, or local days summing their hours that have one.
	var starts []time.Time
	if by == mixDay {
		for d := from; d.Before(to); d = d.AddDate(0, 0, 1) {
			starts = append(starts, d)
		}
	} else {
		for h := from; h.Before(to); h = h.Add(time.Hour) {
			starts = append(starts, h)
		}
	}
	idx := func(t time.Time) int {
		if by == mixDay {
			lt := t.In(loc)
			d := time.Date(lt.Year(), lt.Month(), lt.Day(), 0, 0, 0, 0, loc)
			for i, s := range starts {
				if s.Equal(d) {
					return i
				}
			}
			return -1
		}
		return int(t.Sub(from) / time.Hour)
	}
	sums := make([]*composition.Counts, len(starts))
	for _, p := range pts {
		i := idx(p.From)
		if i < 0 || i >= len(sums) || !p.Mix.Valid() {
			continue
		}
		if sums[i] == nil {
			sums[i] = &composition.Counts{}
		}
		sums[i].Add(p.Mix)
	}
	m := &MixChart{Mode: mode, By: by, Points: len(starts)}
	layers := make([][]float64, len(composition.AllRows))
	for k := range layers {
		layers[k] = make([]float64, len(starts))
	}
	labels := make([]string, len(starts))
	newest := -1
	for i, c := range sums {
		t := starts[i].In(loc)
		if by == mixDay {
			if t.Day() == 1 || t.Weekday() == time.Monday {
				labels[i] = t.Format("01-02")
			}
		} else if t.Hour()%6 == 0 {
			labels[i] = t.Format("15h")
		}
		b := c.Breakdown()
		if !b.OK || b.Total <= 0 {
			for k := range layers {
				layers[k][i] = math.NaN()
			}
			continue
		}
		m.Have++
		newest = i
		for k, r := range composition.AllRows {
			v := float64(b.Count[r])
			if mode == mixShare {
				v = b.Share(r) * 100
			}
			layers[k][i] = v
		}
	}
	if m.Have == 0 {
		return nil, false
	}
	nb := sums[newest].Breakdown()
	for _, r := range composition.AllRows {
		m.Legend = append(m.Legend, MixLegend{Row: string(r), Name: report.MixName(language, r), Share: fmt.Sprintf("%.1f%%", nb.Share(r)*100)})
	}
	if by == mixDay {
		m.Latest = starts[newest].In(loc).Format("01-02")
	} else {
		m.Latest = starts[newest].In(loc).Format("01-02 15:04")
	}
	if by == mixDay {
		ticks = nil // events are drawn on the hourly view only
	}
	m.SVG = stackChart{W: 720, H: 200, Layers: layers, Classes: rowClasses(), XLabels: labels, Percent: mode == mixShare, Ticks: ticks}.render()
	return m, m.SVG != ""
}

func rowClasses() []string {
	out := make([]string, len(composition.AllRows))
	for i, r := range composition.AllRows {
		out[i] = "s-" + string(r)
	}
	return out
}

// stackChart is a stacked area chart: Layers bottom-up, NaN = gap (every
// layer of a point is NaN together). A point standing alone between gaps
// is drawn as a narrow bar, so a single archived hour is still visible.
type stackChart struct {
	W, H    int
	Layers  [][]float64
	Classes []string
	XLabels []string
	Percent bool // 0–100 % axis
	Ticks   []svgTick
}

func (c stackChart) render() template.HTML {
	if len(c.Layers) == 0 {
		return ""
	}
	n := len(c.Layers[0])
	if n < 2 {
		return ""
	}
	fs := float64(c.W) / 40
	padL, padR, padT, padB := fs*3.6, 8.0, fs*0.8, fs*1.9
	// Cumulative tops per point.
	cum := make([][]float64, len(c.Layers)+1)
	for k := range cum {
		cum[k] = make([]float64, n)
	}
	maxV := 0.0
	for i := 0; i < n; i++ {
		s := 0.0
		gap := math.IsNaN(c.Layers[0][i])
		for k := range c.Layers {
			if gap {
				cum[k+1][i] = math.NaN()
				continue
			}
			s += c.Layers[k][i]
			cum[k+1][i] = s
		}
		if gap {
			cum[0][i] = math.NaN()
		}
		if !gap && s > maxV {
			maxV = s
		}
	}
	top, step := niceTop(maxV)
	if c.Percent {
		top, step = 100, 25
	}
	W, H := float64(c.W), float64(c.H)
	pw, ph := W-padL-padR, H-padT-padB
	x := func(i float64) float64 { return padL + pw*i/float64(n-1) }
	y := func(v float64) float64 { return padT + ph*(1-v/top) }
	half := pw / float64(n-1) * 0.35

	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart stack" viewBox="0 0 %d %d" role="img" font-size="%.0f">`, c.W, c.H, fs)
	for v := 0.0; v <= top+step/2; v += step {
		label := chart.Short(v)
		if c.Percent {
			label = fmt.Sprintf("%.0f%%", v)
		}
		fmt.Fprintf(&b, `<line class="grid" x1="%.1f" x2="%.1f" y1="%.1f" y2="%.1f"/>`, padL, W-padR, y(v), y(v))
		fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%.1f" text-anchor="end">%s</text>`, padL-4, y(v)+fs/3, template.HTMLEscapeString(label))
	}
	for i := 0; i < n; {
		if math.IsNaN(cum[1][i]) {
			i++
			continue
		}
		j := i
		for j < n && !math.IsNaN(cum[1][j]) {
			j++
		}
		for k := range c.Layers {
			var pts []string
			if j-i == 1 {
				x0, x1 := x(float64(i))-half, x(float64(i))+half
				pts = []string{fmt.Sprintf("%.1f,%.1f", x0, y(cum[k+1][i])), fmt.Sprintf("%.1f,%.1f", x1, y(cum[k+1][i])),
					fmt.Sprintf("%.1f,%.1f", x1, y(cum[k][i])), fmt.Sprintf("%.1f,%.1f", x0, y(cum[k][i]))}
			} else {
				for p := i; p < j; p++ {
					pts = append(pts, fmt.Sprintf("%.1f,%.1f", x(float64(p)), y(cum[k+1][p])))
				}
				for p := j - 1; p >= i; p-- {
					pts = append(pts, fmt.Sprintf("%.1f,%.1f", x(float64(p)), y(cum[k][p])))
				}
			}
			fmt.Fprintf(&b, `<polygon class="%s" points="%s"/>`, c.Classes[k], strings.Join(pts, " "))
		}
		i = j
	}
	for _, t := range c.Ticks {
		if t.X < 0 || t.X > float64(n-1) {
			continue
		}
		fmt.Fprintf(&b, `<line class="tick %s" x1="%.1f" x2="%.1f" y1="%.1f" y2="%.1f"><title>%s</title></line>`,
			t.Class, x(t.X), x(t.X), padT, H-padB, template.HTMLEscapeString(t.Title))
	}
	for i, l := range c.XLabels {
		if l == "" {
			continue
		}
		fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%.1f" text-anchor="middle">%s</text>`, x(float64(i)), H-fs*0.4, template.HTMLEscapeString(l))
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

// historyTicks are a History's event ticks, placed as historyChart does.
func historyTicks(h History, loc *time.Location) []svgTick {
	var out []svgTick
	for _, e := range h.Events {
		xi := e.At.Sub(h.From).Hours()
		if e.Kind == "alert" || e.Kind == "recovered" || e.Kind == "held" {
			xi--
		}
		out = append(out, svgTick{X: xi, Class: "ev-" + e.Kind, Title: e.At.In(loc).Format("01-02 15:04") + " " + e.Label})
	}
	return out
}
