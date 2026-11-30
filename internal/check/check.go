// Package check is the CheckRunner of SPEC 5: it fetches both windows,
// runs the detection engine, follows up with attribution queries when
// something fired, advances the state machine and hands the result to
// the report and notify layers.
package check

import (
	"context"
	"errors"
	"fmt"
	"github.com/playwjj/flarehound/internal/purpose"
	"html"
	"log"
	"math"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/playwjj/flarehound/internal/analyze"
	"github.com/playwjj/flarehound/internal/block"
	"github.com/playwjj/flarehound/internal/blockeffect"
	"github.com/playwjj/flarehound/internal/calibrate"
	"github.com/playwjj/flarehound/internal/cfapi"
	"github.com/playwjj/flarehound/internal/composition"
	"github.com/playwjj/flarehound/internal/config"
	"github.com/playwjj/flarehound/internal/notify"
	"github.com/playwjj/flarehound/internal/report"
	"github.com/playwjj/flarehound/internal/schedule"
	"github.com/playwjj/flarehound/internal/sim"
	"github.com/playwjj/flarehound/internal/state"
	"github.com/playwjj/flarehound/internal/store"
	"github.com/playwjj/flarehound/internal/suggest"
	"github.com/playwjj/flarehound/internal/wafkit"
)

// API is the subset of the Cloudflare client the runner needs.
type API interface {
	Count(ctx context.Context, zoneID string, from, to time.Time, f cfapi.Filter) (int64, error)
	Top(ctx context.Context, zoneID string, from, to time.Time, dim string, limit int, f cfapi.Filter) ([]cfapi.Face, error)
	FirewallByRule(ctx context.Context, zoneID string, from, to time.Time, limit int) ([]cfapi.Face, error)
	ASNNames(ctx context.Context, zoneID string, from, to time.Time, limit int) (map[int]string, error)
	FirewallTop(ctx context.Context, zoneID string, from, to time.Time, ruleID, dim string, limit int) ([]cfapi.Face, error)
	Capabilities(ctx context.Context, zoneID string) (cfapi.Caps, error)
	MitigatedIPs(ctx context.Context, zoneID string, from, to time.Time, limit int) ([]cfapi.Face, error)
	RuleHits(ctx context.Context, zoneID string, from, to time.Time) (map[string]int64, error)
	DashboardDay(ctx context.Context, zoneID string, date time.Time) (cfapi.Dashboard, error)
	Hourly(ctx context.Context, zoneID string, from, to time.Time, f cfapi.Filter) (map[time.Time]int64, error)
	Sampling(ctx context.Context, zoneID string, from, to time.Time) (int64, float64, error)
	WorkerStats(ctx context.Context, accountID, script string, from, to time.Time) (cfapi.WorkerStat, error)
	OriginStats(ctx context.Context, zoneID string, from, to time.Time) (cfapi.OriginStats, error)
}

// RulesAPI is the read-only REST surface of the WAF audit (read token:
// Zone → WAF: Read, which also covers IP Access Rules; optionally Zone: Read).
type RulesAPI interface {
	Entrypoint(ctx context.Context, zoneID string) (cfapi.Ruleset, bool, error)
	AccessRules(ctx context.Context, zoneID, notesContains string) ([]cfapi.AccessRule, error)
	ZonePlan(ctx context.Context, zoneID string) (string, error)
}

// Sender delivers a rendered message.
type Sender interface {
	Send(ctx context.Context, m notify.Message) error
}

type Runner struct {
	API    API
	Cfg    *config.Config
	Sender Sender
	Store  *store.Store // nil: archive disabled
	Rules  RulesAPI     // nil: WAF audit disabled
	// DryRun prints instead of sending (the Sender does that) and also
	// leaves no trace: no state file write, no alert history — otherwise a
	// dry run would consume the window and advance the alert state.
	DryRun bool

	caps      map[string]cfapi.Caps                            // per zone, probed once per process
	mu        sync.Mutex                                       // guards caps and ruleNames: zones run in parallel
	ruleNames map[string]map[string]string                     // zone → rule id → description, from the last ruleset read
	Now       func() time.Time                                 // default time.Now
	Sleep     func(ctx context.Context, d time.Duration) error // default: timer
}

const (
	mixFaces    = 3  // new sources whose traffic composition an alert reads
	currentTop  = 10 // Top N of the current window (SPEC 6.5)
	baselineTop = 25 // "old faces" list
	settleGrow  = 0.02
)

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) sleep(ctx context.Context, d time.Duration) error {
	if r.Sleep != nil {
		return r.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Caps returns the zone's capability profile, probing it on first use.
// A failed probe assumes everything is available (the pre-probe
// behaviour) and is retried next round.
func (r *Runner) Caps(ctx context.Context, zone config.Zone) cfapi.Caps {
	r.mu.Lock()
	c, ok := r.caps[zone.ZoneID]
	r.mu.Unlock()
	if ok {
		return c
	}
	c, err := r.API.Capabilities(ctx, zone.ZoneID)
	if err != nil {
		log.Printf("zone %s: capability probe failed, assuming full analytics: %v", zone.Name, err)
		return cfapi.AllCaps()
	}
	r.mu.Lock()
	if r.caps == nil {
		r.caps = map[string]cfapi.Caps{}
	}
	r.caps[zone.ZoneID] = c
	r.mu.Unlock()
	var missing []string
	for _, d := range []string{cfapi.DimASN, "clientASNDescription", cfapi.DimVerifiedBot} {
		if !c.HasDim(d) {
			missing = append(missing, d)
		}
	}
	if !c.FirewallEnabled {
		missing = append(missing, "firewall events")
	}
	if len(missing) > 0 {
		log.Printf("zone %s: not available on this plan, degraded: %s", zone.Name, strings.Join(missing, ", "))
	}
	return c
}

// guard is the never-block set the read side knows without a write
// token: Cloudflare's ranges and ASNs, private/reserved space and the
// user's allowlists (origin IPs need DNS access; the block command checks
// those again before acting).
func (r *Runner) guard() block.Protected {
	p := block.Protected{Cloudflare: block.CloudflareFallback(), Allow: r.Cfg.NeverBlock(), AllowASNs: map[int]bool{}}
	for _, a := range r.Cfg.Blocking.NeverBlockASNs {
		p.AllowASNs[a] = true
	}
	return p
}

// Thresholds converts config thresholds into the engine's form.
func Thresholds(cfg *config.Config) analyze.Thresholds {
	t := cfg.Thresholds
	th := analyze.Thresholds{
		TotalUpPct:         t.TotalUpPct,
		WorkerCallsUpPct:   t.WorkerCallsUpPct,
		CPUP50UpPct:        t.CPUP50UpPct,
		DynamicUpPct:       t.DynamicUpPct,
		Origin5xxMultiple:  t.Origin5xxMultiple,
		Origin5xxMin:       t.Origin5xxMin,
		NewFaceMinCount:    t.NewFaceMinCount,
		CollapseDownPct:    t.CollapseDownPct,
		MinCount:           t.MinCount,
		EscalationPct:      t.EscalationPct,
		RecoveryCleanRound: t.RecoveryCleanRound,
		OriginSlowUpPct:    t.OriginSlowUpPct,
		OriginSlowMinMs:    t.OriginSlowMinMs,
		UnreachableMin:     t.UnreachableMin,
		BaselineMinSamples: t.BaselineMinSamples,
	}
	for _, p := range cfg.PathRules {
		up, mc := p.UpPct, p.MinCount
		if up == 0 {
			up = 100
		}
		if mc == 0 {
			mc = 20
		}
		th.PathRules = append(th.PathRules, analyze.PathRule{Name: p.Name, UpPct: up, MinCount: mc})
	}
	return th
}

func known(cfg *config.Config) analyze.Known {
	k := analyze.Known{ASNs: map[int]bool{}, UserAgents: cfg.KnownFaces.UserAgents}
	for _, a := range cfg.KnownFaces.ASNs {
		k.ASNs[a] = true
	}
	return k
}

// like turns a config path pattern ("/login*") into a GraphQL like
// pattern ("/login%").
func like(p string) string { return strings.ReplaceAll(p, "*", "%") }

// StatePath derives a per-zone state file when several zones are
// watched, so their anomaly state machines never mix.
func StatePath(cfg *config.Config, zone config.Zone) string {
	if len(cfg.Cloudflare.Zones) <= 1 {
		return cfg.StateFile
	}
	slug := strings.NewReplacer(".", "-", "/", "-", string(filepath.Separator), "-").Replace(zone.Name)
	return strings.TrimSuffix(cfg.StateFile, ".json") + "-" + slug + ".json"
}

// Measure reads the detection metrics of any window with exactly the
// queries the watch uses — the console's live view must never disagree
// with the alerts on what a number means.
func (r *Runner) Measure(ctx context.Context, zone config.Zone, from, to time.Time) (analyze.Metrics, error) {
	return r.fetch(ctx, zone, schedule.Window{From: from, To: to}, currentTop)
}

func (r *Runner) fetch(ctx context.Context, zone config.Zone, w schedule.Window, top int) (analyze.Metrics, error) {
	var m analyze.Metrics
	var err error
	z, from, to := zone.ZoneID, w.From, w.To
	if m.Total, err = r.API.Count(ctx, z, from, to, cfapi.Filter{}); err != nil {
		return m, fmt.Errorf("total: %w", err)
	}
	if m.Dynamic, err = r.API.Count(ctx, z, from, to, cfapi.Filter{CacheStatus: "dynamic"}); err != nil {
		return m, fmt.Errorf("dynamic: %w", err)
	}
	// One status breakdown serves both the count and the 502/503/504 split.
	o5, err := r.API.Top(ctx, z, from, to, cfapi.DimOriginStatus, 50, cfapi.Filter{OriginStatusFrom: 500, OriginStatusTo: 600})
	if err != nil {
		return m, fmt.Errorf("origin 5xx: %w", err)
	}
	m.Origin5xx, m.Origin5xxBy = byStatus(o5)
	un, err := r.API.Top(ctx, z, from, to, cfapi.DimEdgeStatus, 20, cfapi.OriginUnreachable())
	if err != nil {
		return m, fmt.Errorf("origin unreachable: %w", err)
	}
	m.Unreachable, m.UnreachableBy = byStatus(un)
	m.Measured = []string{analyze.MetricUnreachable} // a measured 0 is a baseline sample
	// Origin latency is an addition, not a pillar: a plan or an API that
	// does not answer it degrades the zone to "not measured", never fails
	// the round.
	if st, err := r.API.OriginStats(ctx, z, from, to); err != nil {
		log.Printf("zone %s: origin latency not measured: %v", zone.Name, err)
	} else if st.Requests > 0 {
		m.Origin = &analyze.OriginMetrics{Requests: st.Requests, TTFBP95ms: st.TTFBP95, TotalP95ms: st.TotalP95,
			TCPP95ms: st.TCPP95, TLSP95ms: st.TLSP95}
	}
	if m.TopUA, err = r.API.Top(ctx, z, from, to, cfapi.DimUserAgent, top, cfapi.Filter{}); err != nil {
		return m, fmt.Errorf("top UA: %w", err)
	}
	if r.Caps(ctx, zone).HasDim(cfapi.DimASN) {
		if m.TopASN, err = r.API.Top(ctx, z, from, to, cfapi.DimASN, top, cfapi.Filter{}); err != nil {
			return m, fmt.Errorf("top ASN: %w", err)
		}
	}
	for _, name := range zone.Workers {
		ws, err := r.API.WorkerStats(ctx, r.Cfg.Cloudflare.AccountID, name, from, to)
		if err != nil {
			return m, fmt.Errorf("worker %s: %w", name, err)
		}
		m.Workers = append(m.Workers, analyze.WorkerMetrics{Name: name, Calls: ws.Requests, CPUP50ms: ws.CPUP50ms, CPUP99ms: ws.CPUP99ms})
	}
	for _, p := range r.Cfg.PathRules {
		f := cfapi.Filter{PathLike: like(p.Path)}
		if p.DynamicOnly {
			f.CacheStatus = "dynamic"
		}
		n, err := r.API.Count(ctx, z, from, to, f)
		if err != nil {
			return m, fmt.Errorf("path %s: %w", p.Name, err)
		}
		if m.Paths == nil {
			m.Paths = map[string]int64{}
		}
		m.Paths[p.Name] = n
	}
	return m, nil
}

// byStatus sums a status breakdown and keys it by status ("502").
func byStatus(fs []cfapi.Face) (int64, map[string]int64) {
	if len(fs) == 0 {
		return 0, nil
	}
	var n int64
	by := make(map[string]int64, len(fs))
	for _, f := range fs {
		n += f.Count
		by[f.Name] += f.Count
	}
	return n, by
}

// verifyBots drops new-face UA findings whose crawler claim is backed by
// the crawler's own ASNs (SPEC 7.3), returning what it verified.
func (r *Runner) verifyBots(ctx context.Context, zone config.Zone, w schedule.Window, fs []analyze.Finding) ([]analyze.Finding, []string, []analyze.Impostor) {
	var out []analyze.Finding
	var verified []string
	var impostors []analyze.Impostor
	for _, f := range fs {
		if f.Rule == analyze.RuleNewFaceUA {
			if _, _, claims := analyze.ClaimedBot(f.Subject); claims {
				v, method := r.verifyBot(ctx, zone, w, f.Subject)
				if v.Verified {
					verified = append(verified, v.Crawler)
					continue
				}
				if v.Impostor() {
					impostors = append(impostors, analyze.Impostor{UA: f.Subject, Crawler: v.Crawler, Count: int64(f.Cur), Verified: v.Share, Method: method})
				}
			}
		}
		out = append(out, f)
	}
	return out, verified, impostors
}

// verifyBot checks a crawler claim. Cloudflare's own verified-bot
// classification is preferred (available on every plan); the crawler's
// ASNs are the fallback where that dimension is missing.
func (r *Runner) verifyBot(ctx context.Context, zone config.Zone, w schedule.Window, ua string) (analyze.Verdict, string) {
	caps := r.Caps(ctx, zone)
	flt := cfapi.Filter{UserAgent: ua}
	switch {
	case caps.HasDim(cfapi.DimVerifiedBot):
		cats, err := r.API.Top(ctx, zone.ZoneID, w.From, w.To, cfapi.DimVerifiedBot, 5, flt)
		if err != nil {
			log.Printf("zone %s: verify bot: %v", zone.Name, err)
			return analyze.Verdict{}, ""
		}
		return analyze.VerifiedByCategory(ua, cats), "verifiedBotCategory"
	case caps.HasDim(cfapi.DimASN):
		asns, err := r.API.Top(ctx, zone.ZoneID, w.From, w.To, cfapi.DimASN, 5, flt)
		if err != nil {
			log.Printf("zone %s: verify bot: %v", zone.Name, err)
			return analyze.Verdict{}, ""
		}
		return analyze.VerifiedBot(ua, asns), "asn"
	}
	return analyze.Verdict{}, ""
}

// settle re-reads windows that look collapsed. If the count is still
// growing, the "collapse" is ingestion lag: the finding is withheld and
// noted as unsettled instead of alerted (SPEC 6).
func (r *Runner) settle(ctx context.Context, zone config.Zone, w schedule.Window, cur *analyze.Metrics, fs []analyze.Finding) ([]analyze.Finding, []string, error) {
	if !analyze.HasCollapse(fs) {
		return fs, nil, nil
	}
	if err := r.sleep(ctx, r.Cfg.SettleDelay()); err != nil {
		return fs, nil, err
	}
	grew := func(before, after int64) bool { return float64(after) > float64(before)*(1+settleGrow) }
	var out []analyze.Finding
	var unsettled []string
	for _, f := range fs {
		switch f.Rule {
		case analyze.RuleCollapseTotal:
			n, err := r.API.Count(ctx, zone.ZoneID, w.From, w.To, cfapi.Filter{})
			if err != nil {
				return fs, nil, err
			}
			if grew(cur.Total, n) {
				unsettled = append(unsettled, f.Key())
				cur.Total = n
				continue
			}
		case analyze.RuleCollapseWorker:
			ws, err := r.API.WorkerStats(ctx, r.Cfg.Cloudflare.AccountID, f.Subject, w.From, w.To)
			if err != nil {
				return fs, nil, err
			}
			if grew(int64(f.Cur), ws.Requests) {
				unsettled = append(unsettled, f.Key())
				continue
			}
		}
		out = append(out, f)
	}
	return out, unsettled, nil
}

// attribute runs the follow-up queries of SPEC 6.6 / 8. Failures degrade
// the attribution instead of failing the round: an alert with partial
// evidence beats no alert.
func (r *Runner) attribute(ctx context.Context, zone config.Zone, w, bw schedule.Window, fs []analyze.Finding, a *analyze.Attribution, ex *store.Snapshot) {
	z := zone.ZoneID
	logErr := func(what string, err error) {
		if err != nil {
			log.Printf("zone %s: attribution %s: %v", zone.Name, what, err)
		}
	}
	var err error
	if ex != nil && len(ex.Cache) > 0 {
		a.CacheCur = ex.Cache
	} else {
		a.CacheCur, err = r.API.Top(ctx, z, w.From, w.To, cfapi.DimCacheStatus, 20, cfapi.Filter{})
		logErr("cache status", err)
	}
	a.CacheBase, err = r.API.Top(ctx, z, bw.From, bw.To, cfapi.DimCacheStatus, 20, cfapi.Filter{})
	logErr("cache status (baseline)", err)

	a.DynamicPaths, err = r.pathDeltas(ctx, z, w, bw, 5)
	logErr("dynamic paths", err)

	a.TopIPs, err = r.API.Top(ctx, z, w.From, w.To, cfapi.DimClientIP, 5, cfapi.Filter{})
	logErr("top IPs", err)

	for _, f := range fs {
		if f.Rule == analyze.RuleOrigin5xx {
			a.Origin5xxPaths, err = r.API.Top(ctx, z, w.From, w.To, cfapi.DimPath, 5, cfapi.Filter{OriginStatusFrom: 500, OriginStatusTo: 600})
			logErr("origin 5xx paths", err)
			break
		}
	}
	for _, f := range fs {
		if f.Rule == analyze.RuleOriginSlow {
			a.OriginPaths, err = r.API.Top(ctx, z, w.From, w.To, cfapi.DimPath, 5, cfapi.OriginAnswered())
			logErr("origin paths", err)
			break
		}
	}

	for _, f := range fs {
		var flt cfapi.Filter
		switch f.Rule {
		case analyze.RuleNewFaceUA:
			flt.UserAgent = f.Subject
		case analyze.RuleNewFaceASN:
			flt.ASN = f.ASN
		default:
			continue
		}
		paths, err := r.API.Top(ctx, z, w.From, w.To, cfapi.DimPath, 3, flt)
		logErr("face paths", err)
		if len(paths) > 0 {
			if a.FacePaths == nil {
				a.FacePaths = map[string][]cfapi.Face{}
			}
			a.FacePaths[f.Subject] = paths
		}
		// What this source's requests were (walled, real, …): the line
		// the watch used to look up by hand. Bounded to a few sources.
		if len(a.Mix) < mixFaces {
			m, err := r.mix(ctx, zone, w, composition.Options{ASN: flt.ASN, UserAgent: flt.UserAgent})
			logErr("face composition", err)
			if m.Valid() {
				if a.Mix == nil {
					a.Mix = map[string]*composition.Counts{}
				}
				a.Mix[f.Subject] = m
			}
		}
	}
	if ex != nil && ex.Composition.Valid() {
		a.ZoneMix = ex.Composition
	}

	caps := r.Caps(ctx, zone)
	if !caps.FirewallEnabled {
		a.FirewallNA = true
	} else if ex != nil && (len(ex.Firewall) > 0 || ex.FirewallNA) {
		a.Firewall, a.FirewallNA = ex.Firewall, ex.FirewallNA
		if len(a.Firewall) > 10 {
			a.Firewall = a.Firewall[:10]
		}
	} else {
		a.Firewall, err = r.API.FirewallByRule(ctx, z, w.From, w.To, 10)
		if err != nil {
			a.FirewallNA = true
			log.Printf("zone %s: firewall events unavailable: %v", zone.Name, err)
		}
	}

	if caps.HasDim("clientASNDescription") {
		a.ASNNames, err = r.API.ASNNames(ctx, z, w.From, w.To, currentTop)
		r.saveASNNames(z, a.ASNNames)
		a.ASNLabels = r.Cfg.ASNLabels()
		logErr("ASN names", err)
	}
	// First round after a start: the ruleset (and its rule names) has not
	// been read yet — read it now so the first alert is labelled too.
	r.mu.Lock()
	_, haveNames := r.ruleNames[zone.ZoneID]
	r.mu.Unlock()
	if !haveNames && r.auditEnabled() && len(a.Firewall) > 0 {
		_, _ = r.readRuleset(ctx, zone)
	}
	a.Firewall = r.labelRules(zone, a.Firewall)
}

// labelRules returns a copy of firewall-event rows with configured rule
// names in place of bare rule IDs ("block firewallCustom:<id>" →
// "block firewallCustom:<name> (<id prefix>)"). The archive keeps raw IDs.
func (r *Runner) labelRules(zone config.Zone, fs []cfapi.Face) []cfapi.Face {
	names := map[string]string{}
	r.mu.Lock()
	for id, n := range r.ruleNames[zone.ZoneID] { // from the ruleset (WAF audit access)
		names[id] = n
	}
	r.mu.Unlock()
	for id, n := range r.Cfg.RuleNames { // config wins
		names[id] = n
	}
	if len(names) == 0 || len(fs) == 0 {
		return fs
	}
	out := make([]cfapi.Face, len(fs))
	for i, f := range fs {
		out[i] = f
		j := strings.LastIndex(f.Name, ":")
		if j < 0 {
			continue
		}
		id := f.Name[j+1:]
		if name, ok := names[id]; ok {
			short := id
			if len(short) > 8 {
				short = short[:8]
			}
			out[i].Name = fmt.Sprintf("%s%s (%s)", f.Name[:j+1], name, short)
		}
	}
	return out
}

// sensitive collects every configured sensitive path pattern (path rules
// and daily checkpoints), keyed by rule name / label.
func sensitive(cfg *config.Config) map[string]string {
	m := map[string]string{}
	for _, p := range cfg.PathRules {
		m[p.Name] = p.Path
	}
	for _, p := range cfg.Daily.Paths {
		k := p.Label
		if k == "" {
			k = p.Path
		}
		if _, dup := m[k]; !dup {
			m[k] = p.Path
		}
	}
	return m
}

// pathDeltas returns the current window's top dynamic paths with their
// baseline counts. Missing from the baseline Top 25 reads as 0 — which,
// under sampling, means "small", not "absent" (SPEC 6).
func (r *Runner) pathDeltas(ctx context.Context, z string, w, bw schedule.Window, n int) ([]analyze.PathDelta, error) {
	dyn := cfapi.Filter{CacheStatus: "dynamic"}
	cur, err := r.API.Top(ctx, z, w.From, w.To, cfapi.DimPath, n, dyn)
	if err != nil {
		return nil, err
	}
	base, err := r.API.Top(ctx, z, bw.From, bw.To, cfapi.DimPath, baselineTop, dyn)
	if err != nil {
		return nil, err
	}
	bm := map[string]int64{}
	for _, b := range base {
		bm[b.Name] = b.Count
	}
	out := make([]analyze.PathDelta, 0, len(cur))
	for _, c := range cur {
		out = append(out, analyze.PathDelta{Path: c.Name, Cur: c.Count, Base: bm[c.Name]})
	}
	return out, nil
}

// Intraday runs one watch round for a zone: the newest settled interval
// against the same interval yesterday.
func (r *Runner) Intraday(ctx context.Context, zone config.Zone) error {
	cfg := r.Cfg
	w := schedule.IntradayWindow(r.now(), cfg.IntradayInterval(), cfg.IntradayOffset())
	bw := w.Shift(-24 * time.Hour)

	sp := StatePath(cfg, zone)
	st, err := state.Load(sp)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	// Last, so the round's own message is never delayed by it; also after
	// a failed or skipped round (a restart: the window is already done).
	defer r.repairGaps(ctx, zone)
	if !st.LastWindow.IsZero() && !w.To.After(st.LastWindow) {
		log.Printf("zone %s: window %s already evaluated, skipping", zone.Name, w)
		return nil
	}

	cur, err := r.fetch(ctx, zone, w, currentTop)
	if err != nil {
		return err
	}
	base, err := r.fetch(ctx, zone, bw, baselineTop)
	if err != nil {
		return err
	}

	th := Thresholds(cfg)
	findings := analyze.Evaluate(cur, base, th, known(cfg))
	long, longN, samples := r.longBaseline(zone, w)
	if long != nil {
		findings = analyze.CrossCheck(findings, analyze.Evaluate(cur, *long, th, known(cfg)))
	}
	// Lines whose archive baseline is still accumulating (a metric added
	// days ago) do not fire, whatever yesterday's single hour says.
	if samples != nil {
		var held []analyze.Finding
		findings, held = analyze.HoldImmature(findings, *samples, th.BaselineMinSamples)
		for _, f := range held {
			log.Printf("zone %s: %s held: baseline accumulating (%d/%d measured same-hour samples)", zone.Name, f,
				samples.Of(analyze.RuleMetric(f.Rule), f.Subject), th.BaselineMinSamples)
		}
	}
	findings, _ = r.labelFaces(ctx, zone, w, findings)
	var attr analyze.Attribution
	findings, attr.VerifiedBots, attr.Impostors = r.verifyBots(ctx, zone, w, findings)
	attr.FaceHistory, attr.ArchiveDays = r.faceHistory(zone, findings)
	attr.Covered = r.coverFaces(ctx, zone, findings)
	findings, attr.Unsettled, err = r.settle(ctx, zone, w, &cur, findings)
	if err != nil {
		return err
	}

	firstAlert := st.FirstAlertAt
	decision := state.Decide(st, findings, th.EscalationPct, th.RecoveryCleanRound, r.now())
	st.LastWindow = w.To

	for _, f := range findings {
		log.Printf("zone %s: finding %s", zone.Name, f)
	}
	for _, u := range attr.Unsettled {
		log.Printf("zone %s: %s withheld: window still filling after settle delay", zone.Name, u)
	}

	ex := r.archiveRound(ctx, zone, w, bw, cur, base)

	var text, htmlBody string
	var imgs []notify.Image
	var sev analyze.Severity
	if decision.Notify() {
		if decision != state.DecRecovered {
			r.attribute(ctx, zone, w, bw, findings, &attr, ex)
			firstAlert = st.FirstAlertAt
		}
		hyps := analyze.Hypothesize(cur, base, findings, attr)
		advice := analyze.Block(cur, base, attr, r.guard().IPProtector())
		var sugs []suggest.Suggestion
		if decision != state.DecRecovered {
			sugs = suggest.Suggest(suggest.Input{Cur: cur, Base: base, Findings: findings, Attr: attr,
				Hypotheses: hyps, Block: advice, ASNNames: attr.ASNNames, ASNLabels: attr.ASNLabels, Protected: r.guard().ASNProtected,
				Sensitive: sensitive(cfg), MinCount: th.MinCount})
		}
		sev = analyze.Assess(cur, base, findings)
		data := report.IntradayData{
			Severity: sev, DashRatio: r.dashRatio(zone), UnreachableMin: th.UnreachableMin,
			Zone: zone.Name, Window: w, Loc: cfg.Location, Decision: decision,
			Cur: cur, Base: base, Findings: findings, Attr: attr,
			Hypotheses: hyps, Block: advice, Suggestions: sugs,
			Since: firstAlert, Long: long, LongN: longN,
		}
		text = report.Intraday(cfg.Report.Language, data)
		// Real rendering gets its own chart when it is part of the story:
		// it crossed a line, or the verdict is "absorbed at the edge" and
		// the flat orange line is the proof.
		withDyn := sev.Level == analyze.SevLow
		for _, f := range findings {
			if f.Rule == analyze.RuleDynamicUp || f.Rule == analyze.RuleCPUUp {
				withDyn = true
			}
		}
		var cs []report.Chart
		imgs, cs = r.charts(ctx, zone, w.To, int(w.To.Sub(w.From)/time.Hour), withDyn)
		if cfg.Report.Visuals {
			htmlBody = report.IntradayHTML(cfg.Report.Language, data, text, cs)
		}
		if r.Store != nil && !r.DryRun {
			if err := r.Store.RecordAlert(zone.ZoneID, w.To, decision.String(), st.Fingerprint, findings); err != nil {
				log.Printf("zone %s: archive alert: %v", zone.Name, err)
			}
		}
	}

	r.rulesetChanged(ctx, zone, st)

	// State first: if delivery fails the message is already in the
	// outbox, and the episode must not re-alert next round.
	if !r.DryRun {
		if err := st.Save(sp); err != nil {
			return fmt.Errorf("state: %w", err)
		}
	}
	if text == "" {
		log.Printf("zone %s: %s quiet (findings=%d, active=%v)", zone.Name, w, len(findings), st.Active)
		return nil
	}
	log.Printf("zone %s: %s decision=%s findings=%d", zone.Name, w, decision, len(findings))
	view := "/movers"
	if decision.String() == "recovered" {
		view = "/"
	}
	return r.Sender.Send(ctx, r.withConsoleLink(notify.Message{Kind: "intraday", Zone: zone.Name, Decision: decision.String(),
		WindowFrom: w.From, WindowTo: w.To, Rules: keys(findings), Severity: sev.Level, Text: text,
		HTML: htmlBody, Images: imgs}, view))
}

// approxAttempts approximates an IP block's attempts from the archived
// IP board (hours' Top 50 IPs stopped at the edge).
func (r *Runner) approxAttempts(zoneID string, t block.Target, from, to time.Time) (block.Approx, bool) {
	if r.Store == nil || t.Type != block.IP {
		return block.Approx{}, false
	}
	hs, err := r.Store.HourSnapshots(zoneID, from, to)
	if err != nil {
		return block.Approx{}, false
	}
	hf := make([]block.HourFaces, 0, len(hs))
	for _, h := range hs {
		hf = append(hf, block.HourFaces{From: h.From, Faces: h.BlockedIPs})
	}
	a, ok := block.ApproxAttempts(t, hf)
	return a, ok && a.Hours > 0
}

// pruneCharts drops the JSONL channel's chart copies older than
// notify.ChartKeep — once a day, with the daily report (a dry run leaves
// the data directory alone). Zones share the directory; the second
// zone's pass finds nothing left to do.
func (r *Runner) pruneCharts() {
	if r.DryRun || r.Cfg.Notify.JSONLFile == "" {
		return
	}
	n, err := notify.PruneCharts(r.Cfg.Notify.JSONLFile, notify.ChartKeep, r.now())
	if err != nil {
		log.Printf("charts cleanup: %v", err)
	} else if n > 0 {
		log.Printf("charts cleanup: removed %d chart(s) older than %d days", n, int(notify.ChartKeep.Hours()/24))
	}
}

// Daily builds and sends the daily report (SPEC 7.1 / 7.4): the last
// 24 hours against the 24 hours before, with fixed checkpoints. It is
// a scheduled report, so it is always sent; problems expand, a clean
// day stays short.
func (r *Runner) Daily(ctx context.Context, zone config.Zone) error {
	cfg := r.Cfg
	w, err := schedule.DailyWindow(r.now(), cfg.Schedule.DailyReportAt, cfg.Location, cfg.IntradayOffset())
	if err != nil {
		return err
	}
	bw := w.Shift(-24 * time.Hour)
	z := zone.ZoneID
	r.pruneCharts()

	cur, err := r.fetch(ctx, zone, w, currentTop)
	if err != nil {
		return err
	}
	base, err := r.fetch(ctx, zone, bw, baselineTop)
	if err != nil {
		return err
	}
	th := Thresholds(cfg)
	d := report.DailyData{Zone: zone.Name, Window: w, Loc: cfg.Location, Cur: cur, Base: base, UnreachableMin: th.UnreachableMin}
	d.Findings = analyze.Evaluate(cur, base, th, known(cfg))
	d.Findings, d.RecordedFaces = r.labelFaces(ctx, zone, w, d.Findings)
	d.Findings, d.VerifiedBots, d.Impostors = r.verifyBots(ctx, zone, w, d.Findings)
	// A full day is settled data; collapse needs no settle re-read here.

	logErr := func(what string, err error) {
		if err != nil {
			log.Printf("zone %s: daily %s: %v", zone.Name, what, err)
			d.Gaps = append(d.Gaps, what)
		}
	}
	var cacheCur, cacheBase []cfapi.Face
	cacheCur, err = r.API.Top(ctx, z, w.From, w.To, cfapi.DimCacheStatus, 20, cfapi.Filter{})
	logErr("cache status", err)
	cacheBase, err = r.API.Top(ctx, z, bw.From, bw.To, cfapi.DimCacheStatus, 20, cfapi.Filter{})
	logErr("cache status (baseline)", err)
	if len(cacheCur) > 0 {
		c := analyze.SplitCost(cacheCur, cacheBase)
		d.Cost = &c
	}
	d.DynamicPaths, err = r.pathDeltas(ctx, z, w, bw, 5)
	logErr("dynamic paths", err)
	// Traffic composition, both days with the same queries. Not measured
	// means the section is left out — the report is then as before.
	d.Mix, err = r.mix(ctx, zone, w, composition.Options{})
	logErr("traffic composition", err)
	if d.Mix != nil {
		d.MixBase, err = r.mix(ctx, zone, bw, composition.Options{})
		logErr("traffic composition (previous day)", err)
	}
	d.MixUpPct, d.MixMin = th.DynamicUpPct, th.MinCount

	caps := r.Caps(ctx, zone)
	if caps.FirewallEnabled {
		d.Firewall, err = r.API.FirewallByRule(ctx, z, w.From, w.To, 10)
		if err != nil {
			d.FirewallNA = true
			log.Printf("zone %s: firewall events unavailable: %v", zone.Name, err)
		} else {
			d.MitigatedIPs, err = r.API.MitigatedIPs(ctx, z, w.From, w.To, 10)
			logErr("mitigated IPs", err)
		}
	} else {
		d.FirewallNA = true
	}
	if !caps.HasDim(cfapi.DimASN) {
		d.NoASN = true
	}
	d.Purpose, err = r.purposeData(ctx, zone, w, bw, cur, base)
	logErr("traffic by purpose", err)

	// Suggestions: the same engine as intraday, on the day's evidence.
	// No per-IP data here, so rate-limit advice (which needs it) cannot fire.
	attr := analyze.Attribution{CacheCur: cacheCur, CacheBase: cacheBase, DynamicPaths: d.DynamicPaths}
	attr.Covered = r.coverFaces(ctx, zone, d.Findings)
	d.Covered = attr.Covered
	if len(d.Findings) > 0 && caps.HasDim("clientASNDescription") {
		attr.ASNNames, err = r.API.ASNNames(ctx, z, w.From, w.To, currentTop)
		r.saveASNNames(z, attr.ASNNames)
		attr.ASNLabels = r.Cfg.ASNLabels()
		d.ASNNames, d.ASNLabels = attr.ASNNames, attr.ASNLabels
		logErr("ASN names", err)
	}
	d.Suggestions = suggest.Suggest(suggest.Input{Cur: cur, Base: base, Findings: d.Findings, Attr: attr,
		Hypotheses: analyze.Hypothesize(cur, base, d.Findings, attr), ASNNames: attr.ASNNames, ASNLabels: attr.ASNLabels,
		Sensitive: sensitive(cfg), MinCount: th.MinCount})

	for _, p := range cfg.Daily.Paths {
		rows, err := r.API.Top(ctx, z, w.From, w.To, cfapi.DimCacheStatus, 20, cfapi.Filter{PathLike: like(p.Path)})
		if err != nil {
			logErr("checkpoint "+p.Path, err)
			continue
		}
		c := analyze.SplitCost(rows, nil)
		label := p.Label
		if label == "" {
			label = p.Path
		}
		d.Checkpoints = append(d.Checkpoints, report.Checkpoint{Label: label, Path: p.Path, OriginReach: c.ExpCur, Max: p.Max})
	}
	for _, a := range cfg.Daily.Artifacts {
		n, err := r.API.Count(ctx, z, w.From, w.To, cfapi.Filter{PathLike: like(a.Path), EdgeStatus: a.EdgeStatus})
		if err != nil {
			logErr("artifact "+a.Label, err)
			continue
		}
		d.Artifacts = append(d.Artifacts, report.ArtifactCount{Label: a.Label, Count: n})
	}

	if r.Store != nil {
		snap := store.Snapshot{Metrics: cur, Cache: cacheCur, Firewall: d.Firewall, FirewallNA: d.FirewallNA, Composition: d.Mix}
		for _, p := range d.DynamicPaths {
			snap.DynamicPaths = append(snap.DynamicPaths, cfapi.Face{Name: p.Path, Count: p.Cur})
		}
		if err := r.Store.PutSnapshot(z, store.Day, w.From, w.To, snap); err != nil {
			log.Printf("zone %s: archive daily: %v", zone.Name, err)
		}
		if evs, err := r.Store.ActiveBlocks(z); err != nil {
			logErr("blocks", err)
		} else {
			for _, ev := range evs {
				t := block.Target{Type: block.Type(ev.Type), Value: ev.Value}
				bs := report.BlockStatus{Target: t.String(), Action: ev.Action, Since: ev.At, ExpiresAt: ev.ExpiresAt}
				var aerr error
				if caps.FirewallEnabled {
					bs.Attempts, aerr = block.Attempts(ctx, r.API, z, ev.RuleID, t, caps.FirewallFrom(w.From, r.now()), w.To)
					bs.AttemptsNA = aerr != nil
				} else {
					// No firewall events (Free): approximate from the IP board.
					bs.AttemptsNA = true
					if a, ok := r.approxAttempts(z, t, w.From, w.To); ok {
						bs.Attempts, bs.Approx, bs.LastHour, bs.AttemptsNA = a.Count, true, a.LastHour, false
					}
				}
				d.Blocks = append(d.Blocks, bs)
			}
		}
		d.BlockEffects = r.blockEffects(ctx, zone, w.From, w.To)
		d.SimAccuracy = r.simAccuracy(ctx, zone)
		if st, err := r.Store.Stats(z); err == nil {
			d.Archive = &report.ArchiveInfo{Hours: st.Hours, Days: st.Days, Oldest: st.Oldest}
			if samples, err := r.Store.SameHour(z, w.To.Add(-time.Hour), w.To, analyze.LongBaselineDays); err == nil {
				d.Archive.LongSamples = len(samples)
				// Lines whose baseline just started accumulating: said once,
				// in the first report after the metric began to be measured
				// (no earlier day measured this hour yet), not every day.
				for _, im := range analyze.ImmatureMetrics(cur, analyze.CountSamples(samples), th.BaselineMinSamples) {
					if im.Samples == 0 {
						d.Archive.Warming = append(d.Archive.Warming, im)
					}
				}
			}
		}
	}

	if st, err := state.Load(StatePath(cfg, zone)); err == nil && st.Active {
		d.ActiveSince = st.FirstAlertAt
		d.ActiveFingerprint = st.Fingerprint
	}

	if r.auditEnabled() {
		ad, err := r.Audit(ctx, zone)
		if err != nil {
			logErr("WAF audit", err)
		} else {
			d.Audit = &ad
		}
	}
	if s, err := r.Calibrate(ctx, zone, 1); err != nil {
		logErr("calibration", err)
	} else if s.Verdict != calibrate.NoData {
		d.Calibration = &s
	}
	d.Firewall = r.labelRules(zone, d.Firewall)
	// System status (plan limits, archive, counting basis) is not news:
	// said when it changes, and weekly.
	notePath := strings.TrimSuffix(StatePath(cfg, zone), ".json") + "-status.json"
	statusKey := report.StatusKey(d)
	d.HideStatus = !state.LoadNote(notePath).Due(statusKey, r.now())
	text := report.Daily(cfg.Report.Language, d)
	imgs, cs := r.charts(ctx, zone, w.To, 0, true)
	htmlBody := ""
	if cfg.Report.Visuals {
		htmlBody = report.DailyHTML(cfg.Report.Language, d, text, cs)
	}
	log.Printf("zone %s: daily report %s (findings=%d)", zone.Name, w, len(d.Findings))
	if err := r.Sender.Send(ctx, r.withConsoleLink(notify.Message{Kind: "daily", Zone: zone.Name,
		WindowFrom: w.From, WindowTo: w.To, Rules: keys(d.Findings), Text: text, HTML: htmlBody, Images: imgs}, "/")); err != nil {
		return err
	}
	if !d.HideStatus {
		if err := (state.StatusNote{Key: statusKey, ShownAt: r.now()}).Save(notePath); err != nil {
			log.Printf("zone %s: daily status note: %v", zone.Name, err)
		}
	}
	return nil
}

// withConsoleLink appends a deep link to the matching console view when
// console.base_url is configured (docs/web-console-revision.md §7 v1.3).
func (r *Runner) withConsoleLink(m notify.Message, view string) notify.Message {
	base := r.Cfg.Console.BaseURL
	if base == "" {
		return m
	}
	link := base + view + "?z=" + url.QueryEscape(m.Zone)
	label := "Console: "
	if r.Cfg.Report.Language == "zh" {
		label = "控制台："
	}
	m.Text = strings.TrimRight(m.Text, "\n") + "\n\n" + label + link
	if m.HTML != "" {
		p := `<p style="margin:16px 0"><a href="` + html.EscapeString(link) + `">` + html.EscapeString(strings.TrimSpace(strings.TrimSuffix(label, ": "))) + ` →</a></p>`
		if i := strings.LastIndex(m.HTML, "</body>"); i >= 0 {
			m.HTML = m.HTML[:i] + p + m.HTML[i:]
		} else {
			m.HTML += p
		}
	}
	return m
}

// keys lists the distinct signal keys of findings, in order.
func keys(fs []analyze.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		if k := f.Key(); !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// IsAccessError reports whether err is a token-permission problem, which
// deserves a louder log line than a transient network error.
func IsAccessError(err error) bool { return errors.Is(err, cfapi.ErrNoAccess) }

// ---- archive (SPEC 6 "本地数据归档") ----

// longBaseline returns the median of the last 28 days' same-hour
// snapshots once the archive has enough of them, else nil, and — with
// any archive at all, however young — the measured samples behind each
// tracked metric (baseline maturity; nil without an archive).
func (r *Runner) longBaseline(zone config.Zone, w schedule.Window) (*analyze.Metrics, int, *analyze.BaselineSamples) {
	if r.Store == nil {
		return nil, 0, nil
	}
	samples, err := r.Store.SameHour(zone.ZoneID, w.From, w.To, analyze.LongBaselineDays)
	if err != nil {
		log.Printf("zone %s: long baseline: %v", zone.Name, err)
		return nil, 0, nil
	}
	cnt := analyze.CountSamples(samples)
	if len(samples) < analyze.LongBaselineMinSamples {
		return nil, len(samples), &cnt
	}
	m := analyze.Ripen(analyze.Median(samples), r.Cfg.Thresholds.BaselineMinSamples)
	return &m, len(samples), &cnt
}

// faceHistory looks up each new face in the archive, before this round
// touches it, so "never seen before" stays true for genuinely new faces.
func (r *Runner) faceHistory(zone config.Zone, fs []analyze.Finding) (map[string]analyze.FaceSeen, int) {
	if r.Store == nil {
		return nil, 0
	}
	days := 0
	if st, err := r.Store.Stats(zone.ZoneID); err == nil && !st.Oldest.IsZero() {
		days = int(r.now().Sub(st.Oldest).Hours() / 24)
	}
	out := map[string]analyze.FaceSeen{}
	for _, f := range fs {
		dim := ""
		switch f.Rule {
		case analyze.RuleNewFaceUA:
			dim = store.DimUA
		case analyze.RuleNewFaceASN:
			dim = store.DimASN
		default:
			continue
		}
		rec, ok, err := r.Store.Face(zone.ZoneID, dim, f.Subject)
		if err != nil {
			log.Printf("zone %s: face history: %v", zone.Name, err)
			continue
		}
		if ok {
			out[f.Subject] = analyze.FaceSeen{First: rec.FirstSeen, Last: rec.LastSeen, MaxCount: rec.MaxCount}
		}
	}
	return out, days
}

// archiveRound stores this round's windows and faces and prunes old
// hours. The current window gets the full breakdown set; the baseline
// window is stored only if absent (it was yesterday's current window, and
// a poorer copy must not overwrite a richer one). Archive failures are
// logged, never fatal: the watch matters more than the history.
// archiveIPs is how many client IPs each archived hour keeps (all
// requests, and stopped at the edge).
const archiveIPs = 50

func (r *Runner) archiveRound(ctx context.Context, zone config.Zone, w, bw schedule.Window, cur, base analyze.Metrics) *store.Snapshot {
	if r.Store == nil {
		return nil
	}
	z := zone.ZoneID
	logErr := func(what string, err error) {
		if err != nil {
			log.Printf("zone %s: archive %s: %v", zone.Name, what, err)
		}
	}
	snap := store.Snapshot{Metrics: cur}
	var err error
	snap.Cache, err = r.API.Top(ctx, z, w.From, w.To, cfapi.DimCacheStatus, 20, cfapi.Filter{})
	logErr("cache status", err)
	snap.DynamicPaths, err = r.API.Top(ctx, z, w.From, w.To, cfapi.DimPath, 10, cfapi.Filter{CacheStatus: "dynamic"})
	logErr("dynamic paths", err)
	// Traffic composition: a failure leaves the hour blank on the curve.
	snap.Composition, err = r.mix(ctx, zone, w, composition.Options{})
	logErr("traffic composition", err)
	// Client IPs for the console's IP board: who keeps hitting, hour by
	// hour. A failure leaves the hour without IPs (shown as a gap).
	// Verified bots (real Googlebot and the like) are split off so they
	// do not fill the list; the query takes twice the list to leave room.
	ips, err := r.API.Top(ctx, z, w.From, w.To, r.Caps(ctx, zone).ClientIPDim(), 2*archiveIPs, cfapi.Filter{})
	logErr("top IPs", err)
	if err == nil {
		snap.TopIPs, snap.BotIPs = cfapi.SplitBots(ips, archiveIPs)
	}
	snap.BlockedIPs, err = r.API.Top(ctx, z, w.From, w.To, cfapi.DimClientIP, archiveIPs, cfapi.EdgeBlocked())
	logErr("blocked IPs", err)
	if r.Caps(ctx, zone).FirewallEnabled {
		snap.Firewall, err = r.API.FirewallByRule(ctx, z, w.From, w.To, 25)
		snap.FirewallNA = err != nil
	} else {
		snap.FirewallNA = true
	}

	logErr("snapshot", r.Store.PutSnapshot(z, store.Hour, w.From, w.To, snap))
	if _, ok, err := r.Store.Snapshot(z, store.Hour, bw.From); err == nil && !ok {
		logErr("baseline snapshot", r.Store.PutSnapshot(z, store.Hour, bw.From, bw.To, store.Snapshot{Metrics: base}))
	}
	logErr("faces", r.Store.TouchFaces(z, store.DimUA, cur.TopUA, w.From))
	logErr("faces", r.Store.TouchFaces(z, store.DimASN, cur.TopASN, w.From))
	logErr("faces", r.Store.TouchFaces(z, store.DimUA, base.TopUA, bw.From))
	logErr("faces", r.Store.TouchFaces(z, store.DimASN, base.TopASN, bw.From))
	logErr("faces", r.Store.TouchFaces(z, store.DimPath, snap.DynamicPaths, w.From))
	// Registered names of this hour's top networks, so the console can show
	// "AS207990 · HostRoyale · hosting" without a lookup (one query).
	if len(cur.TopASN) > 0 && r.Caps(ctx, zone).HasDim("clientASNDescription") {
		names, err := r.API.ASNNames(ctx, z, w.From, w.To, currentTop)
		logErr("asn names", err)
		r.saveASNNames(z, names)
	}

	cutoff := r.now().Add(-time.Duration(r.Cfg.Archive.HourlyRetentionDays) * 24 * time.Hour)
	if ps, err := r.Store.Prune(cutoff); err != nil {
		logErr("prune", err)
	} else if ps.Total() > 0 {
		log.Printf("zone %s: archive pruned %d hourly snapshots, %d faces, %d alerts older than %s%s", zone.Name,
			ps.Hours, ps.Faces, ps.Alerts, cutoff.Format("2006-01-02"), map[bool]string{true: "; free space returned", false: ""}[ps.Reclaimed])
	}
	return &snap
}

// Backfill archives the last `days` days of hourly windows from
// Cloudflare (which keeps ~31 days), so the long baseline is available
// right after deployment instead of four weeks later. Windows already in
// the archive are skipped. Calls are paced to stay well inside the
// GraphQL rate limit; progress is logged.
func (r *Runner) Backfill(ctx context.Context, zone config.Zone, days int, pace time.Duration) error {
	if r.Store == nil {
		return errors.New("archive is disabled")
	}
	cfg := r.Cfg
	latest := schedule.IntradayWindow(r.now(), cfg.IntradayInterval(), cfg.IntradayOffset())
	n := days * int(24*time.Hour/cfg.IntradayInterval())
	done, skipped := 0, 0
	for i := 0; i < n; i++ {
		w := latest.Shift(-time.Duration(i) * cfg.IntradayInterval())
		if _, ok, err := r.Store.Snapshot(zone.ZoneID, store.Hour, w.From); err != nil {
			return err
		} else if ok {
			skipped++
			continue
		}
		started := time.Now()
		if err := r.archiveWindow(ctx, zone, w); err != nil {
			return fmt.Errorf("backfill %s (after %d windows): %w", w, done, err)
		}
		done++
		if done%24 == 0 {
			log.Printf("zone %s: backfill %d/%d windows (back to %s)", zone.Name, done+skipped, n, w.From.Format("2006-01-02 15:04"))
		}
		// Pace counts the queries' own latency: only wait out the rest.
		if rest := pace - time.Since(started); rest > 0 {
			if err := r.sleep(ctx, rest); err != nil {
				return err
			}
		}
	}
	log.Printf("zone %s: backfill finished: %d windows fetched, %d already archived", zone.Name, done, skipped)
	return nil
}

// BackfillPace is the wait per backfilled window: ~1 query per second
// keeps well inside the GraphQL rate limit.
func (r *Runner) BackfillPace(zone config.Zone) time.Duration {
	return time.Duration(5+len(zone.Workers)+len(r.Cfg.PathRules)+r.mixOptions(zone, composition.Options{}).Queries()) * time.Second
}

// mixOptions completes a composition slice with the zone's setting:
// on a Worker zone the empty-UA entries are its cache bookkeeping.
func (r *Runner) mixOptions(zone config.Zone, o composition.Options) composition.Options {
	o.Workers = len(zone.Workers) > 0
	return o
}

// mix reads one window's traffic composition (2–3 queries).
func (r *Runner) mix(ctx context.Context, zone config.Zone, w schedule.Window, o composition.Options) (*composition.Counts, error) {
	return composition.Fetch(ctx, r.API, zone.ZoneID, w.From, w.To, r.mixOptions(zone, o))
}

// archiveWindow fetches one window's headline metrics and archives them
// (no breakdowns: those exist only for windows a round evaluated).
func (r *Runner) archiveWindow(ctx context.Context, zone config.Zone, w schedule.Window) error {
	m, err := r.fetch(ctx, zone, w, baselineTop)
	if err != nil {
		return err
	}
	snap := store.Snapshot{Metrics: m}
	// The composition rides along (the curve has no hole where a round
	// was missed); its failure leaves the hour blank, not the hour missing.
	if snap.Composition, err = r.mix(ctx, zone, w, composition.Options{}); err != nil {
		log.Printf("zone %s: archive %s traffic composition: %v", zone.Name, w, err)
	}
	if err := r.Store.PutSnapshot(zone.ZoneID, store.Hour, w.From, w.To, snap); err != nil {
		return err
	}
	if err := r.Store.TouchFaces(zone.ZoneID, store.DimUA, m.TopUA, w.From); err != nil {
		return err
	}
	return r.Store.TouchFaces(zone.ZoneID, store.DimASN, m.TopASN, w.From)
}

// Gap repair: a round archives only the window it evaluates, so a round
// that did not run (process down, host asleep) or failed half way leaves
// that hour missing for good — a break in the console's charts and a
// sample short in the long baseline. Each round therefore refills, newest
// first, the missing windows of the last archive.gap_repair_days (default
// 7) with their core metrics, paced like -backfill, at most repairMax
// windows and repairBudget of time per round; the rest heals over the
// following rounds. Windows that ended less than repairSkip ago are left
// to the rounds (analytics still arriving), and windows older than the
// zone's plan keeps are not tried.
const (
	repairMax    = 48
	repairBudget = 8 * time.Minute
	repairSkip   = 2 * time.Hour
)

// ArchiveGaps lists the windows gap repair would refill, newest first.
// It reads the local archive only.
func ArchiveGaps(st *store.Store, cfg *config.Config, zone config.Zone, caps cfapi.Caps, now time.Time) ([]schedule.Window, error) {
	span := cfg.GapRepairSpan()
	if st == nil || span <= 0 {
		return nil, nil
	}
	step := cfg.IntradayInterval()
	latest := schedule.IntradayWindow(now, step, cfg.IntradayOffset())
	earliest := caps.HTTPFrom(latest.To.Add(-span), now)
	// Not past the prune cut point either: a refilled hour there would be
	// pruned again by the same round.
	if keep := now.Add(-time.Duration(cfg.Archive.HourlyRetentionDays) * 24 * time.Hour); cfg.Archive.HourlyRetentionDays > 0 && earliest.Before(keep) {
		earliest = keep.Truncate(step).Add(step)
	}
	pts, err := st.HourSeries(zone.ZoneID, earliest, latest.To)
	if err != nil {
		return nil, err
	}
	have := make(map[int64]bool, len(pts))
	for _, p := range pts {
		have[p.From.Unix()] = true
	}
	var out []schedule.Window
	for g := latest; !g.From.Before(earliest); g = g.Shift(-step) {
		if now.Sub(g.To) >= repairSkip && !have[g.From.Unix()] {
			out = append(out, g)
		}
	}
	return out, nil
}

func (r *Runner) repairGaps(ctx context.Context, zone config.Zone) {
	if r.Store == nil || r.DryRun {
		return
	}
	gaps, err := ArchiveGaps(r.Store, r.Cfg, zone, r.Caps(ctx, zone), r.now())
	if err != nil {
		log.Printf("zone %s: archive gaps: %v", zone.Name, err)
		return
	}
	if len(gaps) == 0 {
		return
	}
	pace := r.BackfillPace(zone)
	started := time.Now()
	filled := 0
	for _, g := range gaps {
		if filled >= repairMax || time.Since(started) > repairBudget {
			break
		}
		if filled > 0 && r.sleep(ctx, pace) != nil {
			break
		}
		if err := r.archiveWindow(ctx, zone, g); err != nil {
			log.Printf("zone %s: archive gap %s not filled: %v", zone.Name, g, err)
			break // the API is struggling: the next round tries again
		}
		filled++
	}
	if filled > 0 {
		log.Printf("zone %s: archive gaps filled: %d window(s), %s back to %s; %d left for the next rounds", zone.Name, filled,
			gaps[0].From.In(r.Cfg.Location).Format("01-02 15:04"), gaps[filled-1].From.In(r.Cfg.Location).Format("01-02 15:04"), len(gaps)-filled)
	}
}

// saveASNNames keeps registered ASN names in the archive (best effort).
func (r *Runner) saveASNNames(zone string, names map[int]string) {
	if r.Store == nil || len(names) == 0 {
		return
	}
	if err := r.Store.PutASNNames(names, r.now()); err != nil {
		log.Printf("archive asn names: %v", err)
	}
}

// coverFaces notes the new faces an enabled custom rule already acts on
// ("blocked by rule #3"): their volume is blocked traffic, not new load.
// One ruleset read, only when there are new faces and the audit can run.
func (r *Runner) coverFaces(ctx context.Context, zone config.Zone, fs []analyze.Finding) map[string]analyze.RuleCover {
	var faces []analyze.Finding
	for _, f := range fs {
		if f.Rule == analyze.RuleNewFaceASN || f.Rule == analyze.RuleNewFaceUA {
			faces = append(faces, f)
		}
	}
	if len(faces) == 0 || !r.auditEnabled() {
		return nil
	}
	rs, err := r.readRuleset(ctx, zone)
	if err != nil {
		return nil // best effort: the alert goes out without the note
	}
	rules := make([]wafkit.RuleLite, 0, len(rs.Rules))
	for _, x := range rs.Rules {
		rules = append(rules, wafkit.RuleLite{Action: x.Action, Expr: x.Expression, Desc: x.Description, Enabled: x.Enabled})
	}
	out := map[string]analyze.RuleCover{}
	for _, f := range faces {
		dim, name := "ua", f.Subject
		if f.Rule == analyze.RuleNewFaceASN {
			dim = "asn"
			if f.ASN > 0 {
				name = strconv.Itoa(f.ASN)
			}
		}
		if c, ok := wafkit.Cover(rules, dim, name, zone.Name); ok {
			out[f.Key()+"|"+f.Subject] = c
		}
	}
	return out
}

// blockEffects compares each block made in [from, to) — whose hour after
// has settled — before and after, in one sentence each.
func (r *Runner) blockEffects(ctx context.Context, zone config.Zone, from, to time.Time) []report.BlockEffectLine {
	if r.Store == nil {
		return nil
	}
	evs, err := r.Store.BlockEventsBetween(zone.ZoneID, from, to, 50)
	if err != nil {
		log.Printf("zone %s: block effects: %v", zone.Name, err)
		return nil
	}
	labels := r.Cfg.ASNLabels()
	var out []report.BlockEffectLine
	for i := len(evs) - 1; i >= 0; i-- { // oldest first
		ev := evs[i]
		if ev.Op != "block" {
			continue
		}
		e := blockeffect.Compute(ctx, r.API, zone.ZoneID, ev, r.now(), r.Cfg.IntradayOffset())
		if raw, ok, err := r.Store.BlockSim(ev.ID); err == nil && ok {
			if rep, err := sim.Decode(raw); err == nil {
				e.Predict(rep)
			}
		}
		_, v := e.Verdict(r.Cfg.Report.Language)
		if pl := e.PredictionLine(r.Cfg.Report.Language); pl != "" {
			v += map[bool]string{true: "；", false: "; "}[r.Cfg.Report.Language == "zh"] + pl
		}
		target := block.Target{Type: block.Type(ev.Type), Value: ev.Value}.String()
		if ev.Type == string(block.ASN) {
			if n, err := strconv.Atoi(ev.Value); err == nil && labels[n] != "" {
				target += " (" + labels[n] + ")"
			}
		}
		out = append(out, report.BlockEffectLine{Target: target, Action: ev.Action, At: ev.At, Verdict: v})
	}
	return out
}

// simAccuracyDays is the look-back of the simulator's accuracy line.
const simAccuracyDays = 30

// simAccuracy records the outcome of every block confirmed after a
// simulation once its hour after has settled (what the rule stopped, one
// firewall query each, at most 10 per report), and sums the last 30 days
// up: the simulator's prediction error stays visible.
func (r *Runner) simAccuracy(ctx context.Context, zone config.Zone) *report.SimAccuracy {
	if r.Store == nil {
		return nil
	}
	now := r.now()
	since := now.Add(-simAccuracyDays * 24 * time.Hour)
	pend, err := r.Store.PendingSims(zone.ZoneID, since, 10)
	if err != nil {
		log.Printf("zone %s: simulator outcomes: %v", zone.Name, err)
		return nil
	}
	caps := r.Caps(ctx, zone)
	for _, p := range pend {
		ev := p.Event
		if ev.Op != "block" || now.Sub(ev.At) < time.Hour+r.Cfg.IntradayOffset() {
			continue
		}
		t := block.Target{Type: block.Type(ev.Type), Value: ev.Value}
		o := store.SimOutcome{EventID: ev.ID, Zone: zone.ZoneID, At: ev.At, Target: t.String(), Predicted: -1, Actual: -1}
		if rep, err := sim.Decode(p.Sim); err == nil && rep.NetKnown {
			o.Predicted, o.Upper = rep.NetPerHour(), rep.NetMark() == "≤"
		}
		if o.Predicted >= 0 && ev.RuleID != "" && caps.FirewallEnabled {
			at := ev.At.Truncate(time.Minute)
			n, err := block.Attempts(ctx, r.API, zone.ZoneID, ev.RuleID, t, at, at.Add(time.Hour))
			if err != nil {
				continue // try again with the next report
			}
			o.Actual = n
		}
		if !r.DryRun {
			if err := r.Store.PutSimOutcome(o); err != nil {
				log.Printf("zone %s: simulator outcome: %v", zone.Name, err)
			}
		}
	}
	outs, err := r.Store.SimOutcomes(zone.ZoneID, since)
	if err != nil {
		return nil
	}
	return SimAccuracyOf(outs, simAccuracyDays)
}

// SimAccuracyOf sums recorded outcomes up (nil when none had a prediction).
func SimAccuracyOf(outs []store.SimOutcome, days int) *report.SimAccuracy {
	a := &report.SimAccuracy{Days: days}
	var devs []float64
	for _, o := range outs {
		if o.Predicted < 0 {
			continue
		}
		a.Predicted++
		if o.Upper {
			a.Upper++
		}
		if o.Actual < 0 {
			continue
		}
		a.Measured++
		if o.Predicted < 1 {
			continue // a deviation from ~0 says nothing
		}
		dev := (float64(o.Actual) - o.Predicted) / o.Predicted
		devs = append(devs, dev)
		if a.Worst == "" || math.Abs(dev) > math.Abs(a.WorstDev) {
			a.Worst, a.WorstDev = o.Target, dev
		}
	}
	if a.Predicted == 0 {
		return nil
	}
	if len(devs) > 0 {
		sort.Float64s(devs)
		m := len(devs) / 2
		a.MedianDev = devs[m]
		if len(devs)%2 == 0 {
			a.MedianDev = (devs[m-1] + devs[m]) / 2
		}
	} else {
		a.Measured = 0 // measured, but no prediction above ~0 to compare
	}
	return a
}

// hostingFn judges networks for undeclared automation: the built-in
// network table first, then the registered names the archive recorded.
func (r *Runner) hostingFn() func(int) bool {
	var names map[int]string
	if r.Store != nil {
		names, _ = r.Store.ASNNames()
	}
	return func(asn int) bool { return suggest.Classify(asn, names[asn]) == suggest.Hosting }
}

// purposeFacet reads one window's UA groups and classifies them.
func (r *Runner) purposeFacet(ctx context.Context, zone config.Zone, t *purpose.Table, from, to time.Time, hosting func(int) bool) (purpose.Facet, error) {
	dim := r.Caps(ctx, zone).UAPurposeDim()
	rows, err := r.API.Top(ctx, zone.ZoneID, from, to, dim, purpose.RowLimit, cfapi.Filter{})
	if err != nil {
		return purpose.Facet{}, err
	}
	return t.Facet(purpose.RowsOf(rows), purpose.OptionsFor(dim, hosting)), nil
}

// purposeData is the daily report's traffic by purpose; nil when the
// table is off (the report is then exactly as before) or the window
// could not be read.
func (r *Runner) purposeData(ctx context.Context, zone config.Zone, w, bw schedule.Window, cur, base analyze.Metrics) (*report.PurposeData, error) {
	t := r.Cfg.PurposeTable()
	if !t.OK() {
		return nil, nil
	}
	hosting := r.hostingFn()
	cf, err := r.purposeFacet(ctx, zone, t, w.From, w.To, hosting)
	if err != nil {
		return nil, err
	}
	p := &report.PurposeData{Version: t.Version(), Overrides: t.Overrides(), Cur: cf, CurTotal: cur.Total, BaseTotal: base.Total,
		ASNLabels: r.asnDisplayNames()}
	if p.Base, err = r.purposeFacet(ctx, zone, t, bw.From, bw.To, hosting); err != nil {
		p.BaseNA = true
	}
	return p, nil
}

// asnDisplayNames is the operator's short names over the registered ones.
func (r *Runner) asnDisplayNames() map[int]string {
	out := map[int]string{}
	if r.Store != nil {
		if names, err := r.Store.ASNNames(); err == nil {
			for k, v := range names {
				out[k] = v
			}
		}
	}
	for k, v := range r.Cfg.ASNLabels() {
		out[k] = v
	}
	return out
}

// labelFaces gives new user agents their purpose (from the table, and
// from the UA's own traffic for verification and undeclared automation)
// and takes new training crawlers out of the alert: they are recorded —
// archived like every face, logged, listed in the daily report — but do
// not escalate. Only a training label that is verified, or that the plan
// cannot verify, is taken out: a self-declared, unverified "GPTBot" may
// be anyone and alerts as before. No threshold changes.
func (r *Runner) labelFaces(ctx context.Context, zone config.Zone, w schedule.Window, fs []analyze.Finding) (kept, recorded []analyze.Finding) {
	t := r.Cfg.PurposeTable()
	if !t.OK() {
		return fs, nil
	}
	dim := r.Caps(ctx, zone).UAPurposeDim()
	var hosting func(int) bool
	for _, f := range fs {
		if f.Rule != analyze.RuleNewFaceUA {
			kept = append(kept, f)
			continue
		}
		if hosting == nil {
			hosting = r.hostingFn()
		}
		o := purpose.OptionsFor(dim, hosting)
		rows, err := r.API.Top(ctx, zone.ZoneID, w.From, w.To, dim, 50, cfapi.Filter{UserAgent: f.Subject})
		if err != nil {
			log.Printf("zone %s: purpose of %q: %v", zone.Name, f.Subject, err)
			rows, o = nil, purpose.Options{}
		}
		if lb, ok := t.Classify(f.Subject, purpose.RowsOf(rows), o); ok {
			lb := lb
			f.Purpose = &lb
			if lb.Class == purpose.Training && (lb.Trust == purpose.Verified || !o.HasBot) {
				log.Printf("zone %s: new face %q is a training crawler (%s, %s): recorded, not escalated", zone.Name, f.Subject, lb.Operator, lb.Trust)
				recorded = append(recorded, f)
				continue
			}
		}
		kept = append(kept, f)
	}
	return kept, recorded
}
