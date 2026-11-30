package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/playwjj/flarehound/internal/composition"
	"github.com/playwjj/flarehound/internal/config"
	"github.com/playwjj/flarehound/internal/report"
)

// compositionArgs is one `flarehound composition` request.
type compositionArgs struct {
	hours int
	date  string // YYYY-MM-DD, local: that day instead of the last hours
	asn   int
	ua    string
	paths string // comma-separated path patterns (* wildcard), ORed
}

// runComposition prints the traffic composition (reached the origin,
// served from cache, stopped at the wall, challenge round-trips, edge
// errors) of a window and the same window a day earlier, for the zone or
// one slice of it (a network, a user agent, paths). Read-only.
func runComposition(ctx context.Context, cfg *config.Config, z config.Zone, api composition.API, a compositionArgs, now time.Time, out io.Writer) int {
	loc := cfg.Location
	if loc == nil {
		loc = time.UTC
	}
	var from, to time.Time
	if a.date != "" {
		d, err := time.ParseInLocation("2006-01-02", a.date, loc)
		if err != nil {
			fmt.Fprintf(out, "--date %q: want YYYY-MM-DD\n", a.date)
			return 2
		}
		from, to = d, d.AddDate(0, 0, 1)
		if to.After(now) {
			to = now.Truncate(time.Hour)
		}
	} else {
		if a.hours < 1 || a.hours > 24*7 {
			fmt.Fprintln(out, "--hours takes 1..168")
			return 2
		}
		to = now.Truncate(time.Hour)
		from = to.Add(-time.Duration(a.hours) * time.Hour)
	}
	if !to.After(from) {
		fmt.Fprintln(out, "the window is empty (a day in the future?)")
		return 2
	}
	o := composition.Options{ASN: a.asn, UserAgent: a.ua, Workers: len(z.Workers) > 0}
	var scope []string
	if a.asn > 0 {
		scope = append(scope, fmt.Sprintf("AS%d", a.asn))
	}
	if a.ua != "" {
		scope = append(scope, "UA "+a.ua)
	}
	for _, p := range strings.Split(a.paths, ",") {
		if p = strings.TrimSpace(p); p != "" {
			o.Paths = append(o.Paths, p)
		}
	}
	if len(o.Paths) > 0 {
		scope = append(scope, strings.Join(o.Paths, " | "))
	}
	name := z.Name
	if len(scope) > 0 {
		name += " · " + strings.Join(scope, " · ")
	}
	cur, err := composition.Fetch(ctx, api, z.ZoneID, from, to, o)
	if err != nil {
		fmt.Fprintf(out, "composition: %v\n", err)
		return 1
	}
	base, err := composition.Fetch(ctx, api, z.ZoneID, from.Add(-24*time.Hour), to.Add(-24*time.Hour), o)
	if err != nil {
		base = nil // the comparison is extra
	}
	window := fmt.Sprintf("%s → %s (%s)", from.In(loc).Format("2006-01-02 15:04"), to.In(loc).Format("2006-01-02 15:04"), loc)
	fmt.Fprintln(out, report.Composition(cfg.Report.Language, name, window, cur, base))
	return 0
}
