package report

// Traffic composition (v1.27): what the requests were — reached the
// origin, served from cache, stopped by the firewall, challenge
// round-trips, edge errors. Shares first (they hold across counting
// bases), counts second. A bare "200" total is never shown as real
// traffic: the real row always carries its cache condition and the
// challenge furniture is its own row.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/playwjj/flarehound/internal/composition"
)

// MixName names a composition row for a reader.
func MixName(language string, r composition.Row) string { return lang(language).mixName(r) }

func (l lang) mixName(r composition.Row) string {
	switch r {
	case composition.Real:
		return l.t("reached the origin", "真打源站")
	case composition.Cached:
		return l.t("served from cache", "缓存吸收")
	case composition.Walled:
		return l.t("stopped at the wall", "墙挡掉")
	case composition.Challenge:
		return l.t("challenge round-trips", "挑战往返")
	case composition.Error:
		return l.t("edge errors", "边缘错误")
	}
	return l.t("other (redirects, 404, …)", "其他（跳转、404 等）")
}

// MixMeaning says what a row is, in one clause.
func MixMeaning(language string, r composition.Row) string { return lang(language).mixMeaning(r) }

func (l lang) mixMeaning(r composition.Row) string {
	switch r {
	case composition.Real:
		return l.t("answered 200 by the origin or the Worker, not from cache — origin load and rendering cost are this row",
			"源站或 Worker 真正处理、成功返回（200，没走缓存）——源站压力和渲染成本看这一行")
	case composition.Cached:
		return l.t("answered from cache — no load on the origin (a cache inside a Worker still costs a Worker call)",
			"缓存直接答复——源站不用干活（Worker 内部的缓存仍算一次 Worker 调用）")
	case composition.Walled:
		return l.t("blocked or rate limited (403 / 429)", "被防火墙拦截或限速（403 / 429）")
	case composition.Challenge:
		return l.t("challenge pages and their /cdn-cgi/ files (200) — neither content nor a leak",
			"验证页和 /cdn-cgi/ 下的验证文件（200）——不是内容，也不是漏网")
	case composition.Error:
		return l.t("5xx answered at the edge — a hint only; whether the origin is healthy is the \"origin errors\" line",
			"边缘返回的 5xx——只作提示；源站是否健康看「源站报错」那一行")
	}
	return ""
}

// capital starts an English clause as a sentence.
func (l lang) capital(s string) string {
	if l == "zh" || s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// mixPct renders a share (0..1): one decimal near the ends, whole
// percents in the middle ("4.4%", "31%", "97.6%").
func mixPct(s float64) string {
	p := s * 100
	if p > 0 && p < 0.1 {
		return "<0.1%"
	}
	if p > 0 && p < 10 || p > 90 && p < 100 {
		return fmt.Sprintf("%.1f%%", p)
	}
	return fmt.Sprintf("%.0f%%", p)
}

// MixSummary is the one-line composition: "真打源站 4.4%、缓存吸收 31%、
// 墙挡掉 58%、挑战往返 5%、边缘错误 0.1%". "" when not measured.
func MixSummary(language string, c *composition.Counts) string {
	return lang(language).mixSummary(c.Breakdown())
}

func (l lang) mixSummary(b composition.Breakdown) string {
	if !b.OK || b.Total <= 0 {
		return ""
	}
	var parts []string
	for _, r := range composition.Rows {
		parts = append(parts, l.mixName(r)+" "+mixPct(b.Share(r)))
	}
	return strings.Join(parts, l.t(", ", "、"))
}

// mixVerdict is the daily conclusion line ("" when there is nothing to
// conclude): more traffic that is mostly walled while the origin's share
// stays flat is knocking at the door; real traffic past the report's
// line is named.
func (l lang) mixVerdict(d DailyData) string {
	if d.Mix == nil || d.MixBase == nil {
		return ""
	}
	cur, base := d.Mix.Breakdown(), d.MixBase.Breakdown()
	pct, ok := composition.Change(cur, base, composition.Real)
	steady := l.t("no requests reached the origin either day", "两天都没有真打源站的请求")
	if ok {
		steady = l.pct(pct)
	} else if cur.Count[composition.Real] > 0 {
		steady = l.t("new", "前一天没有")
	}
	switch composition.Judge(cur, base, d.MixUpPct, d.MixMin) {
	case composition.VerdictKnocking:
		return fmt.Sprintf(l.t("Traffic composition: the extra traffic is mostly knocking at the door — %s was stopped at the wall, requests reaching the origin steady (%s). Nothing to do.\n",
			"流量成色：本日增量主要是敲门声——%s 被墙挡掉，真打源站平稳（%s），不用管。\n"),
			mixPct(cur.Share(composition.Walled)), steady)
	case composition.VerdictRealUp:
		return fmt.Sprintf(l.t("Traffic composition: requests that reached the origin %s (%s) — the origin is doing more work.\n",
			"流量成色：真打源站比前一天 %s（%s 次）——源站在多干活。\n"),
			l.pct(pct), n(cur.Count[composition.Real]))
	}
	return ""
}

// mixSection is the daily report's "traffic composition" section.
func (l lang) mixSection(b *strings.Builder, cur, base *composition.Counts) {
	c := cur.Breakdown()
	if !c.OK || c.Total <= 0 {
		return
	}
	p := base.Breakdown()
	b.WriteString("\n" + l.t("Traffic composition (what the requests were; read the shares — counts are FlareHound's, about twice the dashboard's):\n",
		"流量成色（这些请求是什么性质；以占比为准——次数是 FlareHound 口径，约为面板的 2 倍）：\n"))
	fmt.Fprintf(b, "  %s\n", l.mixSummary(c))
	for _, r := range composition.Rows {
		line := "- " + l.mixName(r) + " " + mixPct(c.Share(r))
		if p.OK && p.Total > 0 {
			line += fmt.Sprintf(l.t(" (previous day %s): %s (%s).", "（前一天 %s）：%s 次（%s）。"),
				mixPct(p.Share(r)), n(c.Count[r]), l.delta(float64(c.Count[r]), float64(p.Count[r])))
		} else {
			line += fmt.Sprintf(l.t(": %s.", "：%s 次。"), n(c.Count[r]))
		}
		fmt.Fprintf(b, "%s%s%s\n", line, l.t(" ", ""), l.capital(l.mixMeaning(r)))
	}
	if o := c.Count[composition.Other]; o > 0 {
		fmt.Fprintf(b, l.t("- not in the five rows: other %s (%s; %s)\n", "- 不计入以上五项：其他 %s（%s；%s 次）\n"),
			mixPct(c.Share(composition.Other)), otherStatuses(c.OtherBy, 4), n(o))
	}
	if c.CleanUA {
		fmt.Fprintf(b, l.t("- Worker bookkeeping (requests without a user agent: the Worker's own cache reads and writes): %s, left out of every row\n",
			"- Worker 内部记录（没有标识的请求：Worker 自己的缓存读写）%s 条，已扣除，不计入任何一行\n"), n(c.Bookkeeping))
	}
}

// otherStatuses lists the biggest statuses of the "other" row.
func otherStatuses(by map[string]int64, max int) string {
	type kv struct {
		k string
		v int64
	}
	var xs []kv
	for k, v := range by {
		xs = append(xs, kv{k, v})
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].v > xs[j].v || xs[i].v == xs[j].v && xs[i].k < xs[j].k })
	var parts []string
	for i, x := range xs {
		if i == max {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, x.k+" "+n(x.v))
	}
	return strings.Join(parts, ", ")
}

// mixLine is one sentence on a source's (or the zone's) composition in
// an alert: its largest row first, then the origin's share.
// "98.9% stopped at the wall (403 / 429); reached the origin 0.3%".
func (l lang) mixLine(c *composition.Counts) string {
	b := c.Breakdown()
	if !b.OK || b.Total <= 0 {
		return ""
	}
	dom := b.Dominant()
	s := fmt.Sprintf(l.t("%s %s", "%s 为%s"), mixPct(b.Share(dom)), l.mixName(dom))
	if dom == composition.Walled {
		s += l.t(" (403 / 429)", "（403 / 429）")
	}
	if dom != composition.Real {
		s += fmt.Sprintf(l.t("; reached the origin %s", "；真打源站 %s"), mixPct(b.Share(composition.Real)))
	}
	return s
}

// Composition renders the CLI view of one window against the window a
// day earlier (base may be nil).
func Composition(language, scope, window string, cur, base *composition.Counts) string {
	l := lang(language)
	var b strings.Builder
	fmt.Fprintf(&b, l.t("Traffic composition · %s\n%s\n", "流量成色 · %s\n%s\n"), scope, window)
	c := cur.Breakdown()
	if !c.OK || c.Total <= 0 {
		b.WriteString(l.t("No requests in the window.\n", "这段时间没有请求。\n"))
		return strings.TrimRight(b.String(), "\n")
	}
	l.mixSection(&b, cur, base)
	return strings.TrimRight(b.String(), "\n")
}

// mixColors are the composition rows' colours (email and console agree).
var mixColors = map[composition.Row]string{
	composition.Real:      cOrange,
	composition.Cached:    cGreen,
	composition.Challenge: "#7c3aed",
	composition.Walled:    cBlue,
	composition.Error:     cRed,
	composition.Other:     cGrayBr,
}

// mixBar is the composition as one stacked bar plus a legend (email).
func (l lang) mixBar(cur, base *composition.Counts) string {
	c := cur.Breakdown()
	if !c.OK || c.Total <= 0 {
		return ""
	}
	p := base.Breakdown()
	var segs, legend strings.Builder
	for _, r := range composition.AllRows {
		w := c.Share(r) * 100
		if w >= 0.5 {
			fmt.Fprintf(&segs, `<td style="background:%s;height:14px;width:%.1f%%"></td>`, mixColors[r], w)
		}
		if r == composition.Other {
			continue
		}
		was := ""
		if p.OK && p.Total > 0 {
			was = ` <span style="color:` + cMuted + `">(` + esc(fmt.Sprintf(l.t("previous day %s", "前一天 %s"), mixPct(p.Share(r)))) + `)</span>`
		}
		legend.WriteString(`<div style="font-size:13px;margin:3px 0"><span style="display:inline-block;width:10px;height:10px;background:` + mixColors[r] + `;margin-right:6px"></span>` +
			esc(l.mixName(r)) + `: <b>` + mixPct(c.Share(r)) + `</b> · ` + n(c.Count[r]) + was + `</div>`)
	}
	return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-radius:4px;overflow:hidden"><tr>` +
		segs.String() + `</tr></table>` + legend.String()
}
