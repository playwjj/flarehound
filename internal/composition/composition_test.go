package composition

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/playwjj/flarehound/internal/cfapi"
)

// fakeAPI answers the three parts from fixed matrices and records filters.
type fakeAPI struct {
	main, cdn, book map[string]int64
	seen            []cfapi.Filter
}

func (f *fakeAPI) Top(_ context.Context, _ string, _, _ time.Time, dim string, _ int, flt cfapi.Filter) ([]cfapi.Face, error) {
	if dim != Dim {
		panic("dim " + dim)
	}
	f.seen = append(f.seen, flt)
	m := f.cdn
	switch {
	case strings.Contains(flt.Where, `userAgent:""`):
		m = f.book
	case strings.Contains(flt.Where, "_notlike"):
		m = f.main
	}
	var out []cfapi.Face
	for k, v := range m {
		out = append(out, cfapi.Face{Name: k, Count: v})
	}
	return out, nil
}

var t0 = time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		st    int
		cache string
		cdn   bool
		want  Row
	}{
		{200, "dynamic", false, Real}, {200, "miss", false, Real}, {200, "expired", false, Real}, {200, "bypass", false, Real},
		{200, "hit", false, Cached}, {200, "stale", false, Cached}, {200, "revalidated", false, Cached},
		{200, "none", false, Other}, {200, "unknown", false, Other}, // a 200 of unknown make-up is never "real"
		{200, "dynamic", true, Challenge}, {200, "none", true, Challenge},
		{403, "none", false, Walled}, {429, "none", false, Walled}, {403, "none", true, Walled},
		{502, "dynamic", false, Error}, {504, "miss", false, Error},
		{301, "dynamic", false, Other}, {404, "dynamic", false, Other}, {204, "none", false, Other},
	} {
		if got := Classify(c.st, c.cache, c.cdn); got != c.want {
			t.Errorf("Classify(%d, %q, %v) = %s, want %s", c.st, c.cache, c.cdn, got, c.want)
		}
	}
}

// TestBlockedNetwork reproduces the AS51396 slice of 2026-11-30: 119,600
// requests, 95.6% answered 403, every 200 a /cdn-cgi/ file — walled over
// 95%, challenge carries the 200s, nothing reached the origin.
func TestBlockedNetwork(t *testing.T) {
	api := &fakeAPI{
		main: map[string]int64{"403 none": 114_340, "404 none": 120},
		cdn:  map[string]int64{"200 none": 5_140},
	}
	c, err := Fetch(context.Background(), api, "z", t0, t0.Add(24*time.Hour), Options{ASN: 51396, Workers: true})
	if err != nil {
		t.Fatal(err)
	}
	b := c.Breakdown()
	if b.Total != 119_600 || b.Share(Walled) < 0.95 || b.Count[Real] != 0 || b.Count[Challenge] != 5_140 {
		t.Fatalf("breakdown = %+v", b)
	}
	if b.Dominant() != Walled {
		t.Fatalf("dominant = %s", b.Dominant())
	}
	// ASN slice on a Worker zone: three queries, all on the network.
	if len(api.seen) != 3 {
		t.Fatalf("queries = %d", len(api.seen))
	}
	for _, f := range api.seen {
		if f.ASN != 51396 {
			t.Errorf("query lost the slice: %+v", f)
		}
	}
	if w := api.seen[0].Where; w != `AND:[{userAgent_neq:""},{clientRequestPath_notlike:"/cdn-cgi/%"}]` {
		t.Errorf("main filter = %s", w)
	}
}

// TestHomepageCacheTrajectory: the seven language home pages after the
// home-page cache went live — cached share 52% → 95% → 97.6%.
func TestHomepageCacheTrajectory(t *testing.T) {
	paths := []string{"/", "/zh", "/ja", "/ko", "/es", "/fr", "/de"}
	var got []float64
	for _, hit := range []int64{5_200, 9_500, 9_760} {
		api := &fakeAPI{main: map[string]int64{"200 hit": hit, "200 dynamic": 10_000 - hit}}
		c, err := Fetch(context.Background(), api, "z", t0, t0.Add(24*time.Hour), Options{Paths: paths})
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, c.Breakdown().Share(Cached))
		if w := api.seen[0].Where; !strings.Contains(w, `{OR:[{clientRequestPath:"/"},{clientRequestPath:"/zh"}`) {
			t.Fatalf("path slice not ORed: %s", w)
		}
		if len(api.seen) != 2 { // not a Worker zone: no bookkeeping query
			t.Fatalf("queries = %d", len(api.seen))
		}
	}
	want := []float64{0.52, 0.95, 0.976}
	for i := range want {
		if math.Abs(got[i]-want[i]) > 1e-9 {
			t.Fatalf("cached shares = %v, want %v", got, want)
		}
	}
}

// TestFloodDay: a flood day's shares add up to 100% with the bookkeeping
// left out, and the wall is the largest row.
func TestFloodDay(t *testing.T) {
	c := &Counts{
		Main:        map[string]int64{"200 dynamic": 1_100_000, "200 hit": 6_000_000, "403 none": 15_500_000, "429 none": 300_000, "301 none": 100_000, "502 dynamic": 400},
		Furniture:   map[string]int64{"200 none": 1_200_000},
		Bookkeeping: map[string]int64{"200 hit": 150_000, "504 miss": 50_000},
		CleanUA:     true,
	}
	b := c.Breakdown()
	sum := 0.0
	for _, r := range AllRows {
		sum += b.Share(r)
	}
	if math.Abs(sum-1) > 1e-9 || b.Dominant() != Walled || b.Bookkeeping != 200_000 || b.Total != 24_200_400 {
		t.Fatalf("sum %v, breakdown %+v", sum, b)
	}
	if b.Count[Error] != 400 { // the bookkeeping 504s are not edge errors
		t.Fatalf("errors = %d", b.Count[Error])
	}
}

func TestJudge(t *testing.T) {
	base := (&Counts{Main: map[string]int64{"200 dynamic": 10_000, "200 hit": 30_000, "403 none": 20_000}}).Breakdown()
	knock := (&Counts{Main: map[string]int64{"200 dynamic": 10_300, "200 hit": 30_000, "403 none": 90_000}}).Breakdown()
	real := (&Counts{Main: map[string]int64{"200 dynamic": 18_000, "200 hit": 30_000, "403 none": 20_000}}).Breakdown()
	if v := Judge(knock, base, 50, 1000); v != VerdictKnocking {
		t.Errorf("knocking: %v", v)
	}
	if v := Judge(real, base, 50, 1000); v != VerdictRealUp {
		t.Errorf("real up: %v", v)
	}
	if v := Judge(base, base, 50, 1000); v != VerdictNone {
		t.Errorf("flat: %v", v)
	}
	if v := Judge(knock, Breakdown{}, 50, 1000); v != VerdictNone {
		t.Errorf("no previous day: %v", v)
	}
}

// TestDamagedValue: a damaged archived value marks the counts broken
// instead of failing the snapshot, and is never read as zero traffic.
func TestDamagedValue(t *testing.T) {
	var snap struct {
		Total int64   `json:"total"`
		Mix   *Counts `json:"composition"`
	}
	if err := json.Unmarshal([]byte(`{"total":5,"composition":{"main":"oops"}}`), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Total != 5 || snap.Mix.Valid() || snap.Mix.Breakdown().OK {
		t.Fatalf("damaged value read as %+v", snap.Mix)
	}
	var none *Counts
	if none.Valid() || none.Breakdown().OK {
		t.Fatal("nil counts are valid")
	}
	sum := &Counts{}
	sum.Add(snap.Mix)
	sum.Add(&Counts{Main: map[string]int64{"200 dynamic": 3}})
	sum.Add(&Counts{Main: map[string]int64{"200 dynamic": 4}, Bookkeeping: map[string]int64{"200 hit": 1}, CleanUA: true})
	if sum.Main["200 dynamic"] != 7 || sum.Bookkeeping["200 hit"] != 1 || !sum.CleanUA {
		t.Fatalf("sum = %+v", sum)
	}
}
