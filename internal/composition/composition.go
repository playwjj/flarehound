// Package composition is the traffic-composition facet: what a window's
// requests actually were, split by edge status × cache status.
//
// A bare "200" count overstates real traffic: the managed-challenge page
// and its /cdn-cgi/ furniture answer 200, a Worker's Cache API
// bookkeeping answers 200 (read hit), 504 (read miss) and 204 (write),
// and a cache hit costs the origin nothing. So the archive keeps the raw
// status × cache matrix (three disjoint parts: ordinary requests,
// /cdn-cgi/ furniture, and on Worker zones the empty-user-agent
// bookkeeping), and the rows are classified when shown — a revised
// classification then applies to history too, like the purpose facet.
//
// The rows:
//
//	real       edge 200 with a cache status that went to the origin or
//	           the Worker (dynamic, miss, expired, bypass)
//	cached     edge 200 served from cache (hit, stale, updating, revalidated)
//	walled     edge 403 and 429: blocks and rate limits
//	challenge  edge 200 under /cdn-cgi/ (challenge furniture): neither
//	           content nor a leak
//	error      edge 5xx, bookkeeping left out — a hint only: origin
//	           health is still read from originResponseStatus
//	other      the rest (3xx, 204, 404, other 4xx, unrecognised cache
//	           statuses): in the details only
//
// Bookkeeping is counted apart and is in no row's share.
package composition

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/playwjj/flarehound/internal/cfapi"
)

// Row is one line of the composition.
type Row string

const (
	Real      Row = "real"
	Cached    Row = "cached"
	Walled    Row = "walled"
	Challenge Row = "challenge"
	Error     Row = "error"
	Other     Row = "other"
)

// Rows are the five rows a report shows, in order; Other is apart.
var Rows = []Row{Real, Cached, Walled, Challenge, Error}

// AllRows is Rows and Other (stacked charts: they add up to the total).
var AllRows = []Row{Real, Cached, Challenge, Walled, Error, Other}

// Dim is the grouping of every composition query.
const Dim = cfapi.DimEdgeStatus + " " + cfapi.DimCacheStatus

// FurniturePrefix is the challenge platform's path prefix.
const FurniturePrefix = "/cdn-cgi/"

// rowLimit is generous: status × cache combinations are a few dozen.
const rowLimit = 200

// Counts is a window's raw matrix, as archived. Cells are keyed
// "<edge status> <cache status>" ("200 dynamic"). The three parts are
// disjoint: Main holds requests outside /cdn-cgi/, Furniture the ones
// under it, Bookkeeping the empty-user-agent entries of a Worker zone
// (then left out of Main and Furniture; CleanUA says so).
type Counts struct {
	Main        map[string]int64 `json:"main,omitempty"`
	Furniture   map[string]int64 `json:"cdn_cgi,omitempty"`
	Bookkeeping map[string]int64 `json:"bookkeeping,omitempty"`
	CleanUA     bool             `json:"clean_ua,omitempty"`
	// Broken is set when an archived value could not be read: the hour
	// is then treated as not measured (never as zero).
	Broken bool `json:"-"`
}

// UnmarshalJSON never fails: a damaged archived value marks the counts
// Broken instead of making the whole hourly snapshot unreadable.
func (c *Counts) UnmarshalJSON(b []byte) error {
	type plain Counts
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		*c = Counts{Broken: true}
		return nil
	}
	*c = Counts(p)
	return nil
}

// Valid reports whether c holds a measured composition.
func (c *Counts) Valid() bool { return c != nil && !c.Broken && c.Main != nil }

// Options narrow a composition to a slice of the traffic.
type Options struct {
	ASN       int
	UserAgent string
	// Paths are path patterns (* wildcard); several are ORed.
	Paths []string
	// Workers: the zone runs Workers — empty-UA entries are their cache
	// bookkeeping, split off (and counted apart unless a user agent is set).
	Workers bool
}

// API is what Fetch needs from the Cloudflare client.
type API interface {
	Top(ctx context.Context, zoneID string, from, to time.Time, dim string, limit int, f cfapi.Filter) ([]cfapi.Face, error)
}

func q(s string) string { b, _ := json.Marshal(s); return string(b) }

func pathCond(p string) string {
	if strings.Contains(p, "*") {
		return "{clientRequestPath_like:" + q(strings.ReplaceAll(p, "*", "%")) + "}"
	}
	return "{clientRequestPath:" + q(p) + "}"
}

// filter renders the slice plus extra conditions as one filter. Extra
// conditions go into an AND list so they never collide with a key the
// slice already uses (two clientRequestPath_like keys in one object).
func (o Options) filter(extra ...string) cfapi.Filter {
	f := cfapi.Filter{ASN: o.ASN, UserAgent: o.UserAgent}
	conds := append([]string(nil), extra...)
	if len(o.Paths) == 1 {
		conds = append(conds, pathCond(o.Paths[0]))
	} else if len(o.Paths) > 1 {
		var ors []string
		for _, p := range o.Paths {
			ors = append(ors, pathCond(p))
		}
		conds = append(conds, "{OR:["+strings.Join(ors, ",")+"]}")
	}
	if len(conds) > 0 {
		f.Where = "AND:[" + strings.Join(conds, ",") + "]"
	}
	return f
}

// Queries is how many queries Fetch makes for o.
func (o Options) Queries() int {
	if o.Workers && o.UserAgent == "" {
		return 3
	}
	return 2
}

// Fetch reads a window's composition: two queries (ordinary requests,
// /cdn-cgi/ furniture), three on a Worker zone (the bookkeeping).
func Fetch(ctx context.Context, api API, zoneID string, from, to time.Time, o Options) (*Counts, error) {
	notFurniture := "{clientRequestPath_notlike:" + q(FurniturePrefix+"%") + "}"
	furniture := "{clientRequestPath_like:" + q(FurniturePrefix+"%") + "}"
	var clean []string
	c := &Counts{}
	if o.Workers && o.UserAgent == "" {
		clean = []string{"{userAgent_neq:" + q("") + "}"}
		c.CleanUA = true
	}
	read := func(extra ...string) (map[string]int64, error) {
		rows, err := api.Top(ctx, zoneID, from, to, Dim, rowLimit, o.filter(append(append([]string(nil), clean...), extra...)...))
		if err != nil {
			return nil, err
		}
		m := make(map[string]int64, len(rows))
		for _, r := range rows {
			m[r.Name] += r.Count
		}
		return m, nil
	}
	var err error
	if c.Main, err = read(notFurniture); err != nil {
		return nil, fmt.Errorf("composition: %w", err)
	}
	if c.Furniture, err = read(furniture); err != nil {
		return nil, fmt.Errorf("composition (/cdn-cgi/): %w", err)
	}
	if c.CleanUA {
		clean = nil
		if c.Bookkeeping, err = read("{userAgent:" + q("") + "}"); err != nil {
			return nil, fmt.Errorf("composition (bookkeeping): %w", err)
		}
	}
	return c, nil
}

// Add sums b into c (days built from hours). A nil or invalid b adds nothing.
func (c *Counts) Add(b *Counts) {
	if !b.Valid() {
		return
	}
	if c.Main == nil {
		c.Main = map[string]int64{}
	}
	add := func(dst *map[string]int64, src map[string]int64) {
		if len(src) == 0 {
			return
		}
		if *dst == nil {
			*dst = map[string]int64{}
		}
		for k, v := range src {
			(*dst)[k] += v
		}
	}
	add(&c.Main, b.Main)
	add(&c.Furniture, b.Furniture)
	add(&c.Bookkeeping, b.Bookkeeping)
	c.CleanUA = c.CleanUA || b.CleanUA
}

var (
	realCache   = map[string]bool{"dynamic": true, "miss": true, "expired": true, "bypass": true}
	cachedCache = map[string]bool{"hit": true, "stale": true, "updating": true, "revalidated": true}
)

func cell(key string) (status int, cache string) {
	s, c, _ := strings.Cut(key, " ")
	status, _ = strconv.Atoi(s)
	return status, strings.ToLower(c)
}

// Classify files one cell. furniture: the request was under /cdn-cgi/.
func Classify(status int, cache string, furniture bool) Row {
	switch {
	case status == 200 && furniture:
		return Challenge
	case status == 200 && realCache[cache]:
		return Real
	case status == 200 && cachedCache[cache]:
		return Cached
	case status == 403 || status == 429:
		return Walled
	case status >= 500 && status < 600:
		return Error
	}
	return Other
}

// Breakdown is a classified composition.
type Breakdown struct {
	OK          bool // a measured composition (false: not measured, or damaged)
	Count       map[Row]int64
	Total       int64 // all rows, Other included; bookkeeping left out
	Bookkeeping int64
	CleanUA     bool
	// Statuses: the Other row by edge status ("404" → n), for the details.
	OtherBy map[string]int64
}

// Breakdown classifies c.
func (c *Counts) Breakdown() Breakdown {
	b := Breakdown{Count: map[Row]int64{}}
	if !c.Valid() {
		return b
	}
	b.OK, b.CleanUA = true, c.CleanUA
	put := func(m map[string]int64, furniture bool) {
		for k, v := range m {
			if v <= 0 {
				continue
			}
			st, cache := cell(k)
			r := Classify(st, cache, furniture)
			b.Count[r] += v
			b.Total += v
			if r == Other {
				if b.OtherBy == nil {
					b.OtherBy = map[string]int64{}
				}
				b.OtherBy[strconv.Itoa(st)] += v
			}
		}
	}
	put(c.Main, false)
	put(c.Furniture, true)
	for _, v := range c.Bookkeeping {
		b.Bookkeeping += v
	}
	return b
}

// Share is a row's share of the total, 0..1.
func (b Breakdown) Share(r Row) float64 {
	if b.Total <= 0 {
		return 0
	}
	return float64(b.Count[r]) / float64(b.Total)
}

// Dominant is the largest of the five rows (Other left out).
func (b Breakdown) Dominant() Row {
	best := Real
	for _, r := range Rows {
		if b.Count[r] > b.Count[best] {
			best = r
		}
	}
	return best
}

// Change is a row's change between two windows, in percent; ok is false
// when the earlier window had none of it.
func Change(cur, base Breakdown, r Row) (pct float64, ok bool) {
	if !base.OK || base.Count[r] <= 0 {
		return 0, false
	}
	return (float64(cur.Count[r]) - float64(base.Count[r])) / float64(base.Count[r]) * 100, true
}

// Verdict is the conclusion a daily report draws from the composition.
type Verdict int

const (
	VerdictNone       Verdict = iota
	VerdictKnocking           // more requests, mostly walled, real flat: nothing to do
	VerdictRealUp             // real rose past the line: the origin is taking it
	VerdictRealSteady         // walled is most of it, no increase to explain
)

// Judge draws the daily conclusion: real up by upPct (and at least
// minCount) names it; otherwise more traffic that is mostly walled while
// real stays within the line is "knocking at the door".
func Judge(cur, base Breakdown, upPct float64, minCount int64) Verdict {
	if !cur.OK || !base.OK {
		return VerdictNone
	}
	pct, ok := Change(cur, base, Real)
	if ok && pct >= upPct && cur.Count[Real] >= minCount {
		return VerdictRealUp
	}
	if cur.Share(Walled) > 0.5 && (!ok || pct < upPct) {
		if cur.Total > base.Total {
			return VerdictKnocking
		}
		return VerdictRealSteady
	}
	return VerdictNone
}
