package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	r "bei3mat6.mygo/internal/recordcodec"
	"bei3mat6.mygo/internal/urlmatch"
	"github.com/egoist/mygo/ui"
)

var urlRuleLabels = []string{"精确主机", "基础域", "永不匹配"}
var urlRuleCodes = []string{"host", "base_domain", "never"}

func urlRuleLabel(mode string) string {
	switch mode {
	case "host":
		return "精确主机"
	case "base_domain":
		return "基础域"
	case "never":
		return "永不匹配"
	case "":
		return "未启用（保留）"
	case "exact":
		return "精确网址（保留）"
	case "starts_with":
		return "前缀匹配（保留）"
	default:
		return mode + "（保留）"
	}
}

func (e *entry) ensureURLRowKeys() {
	for len(e.urlRowKeys) < len(e.URLs) {
		e.urlNextKey++
		e.urlRowKeys = append(e.urlRowKeys, e.urlNextKey)
	}
	if len(e.urlRowKeys) > len(e.URLs) {
		e.urlRowKeys = e.urlRowKeys[:len(e.URLs)]
	}
}

func (a *application) urlRulesEditor(c *ui.Context, e *entry) {
	if e.Kind != "login" {
		return
	}
	e.ensureURLRowKeys()
	p := a.palette
	title := "匹配网址与规则"
	if len(e.URLs) > 0 {
		title = fmt.Sprintf("匹配网址与规则 (%d)", len(e.URLs))
	}
	svFormSection(c, p, "globe", title, nil, func() {
		ui.Text(c, "主网站用于一键打开网页；此处规则用于匹配自动填充候选（「永不匹配」仅停用本行）。").FontSize(12).TextColor(p.muted)
		removeIdx := -1
		for i := range e.URLs {
			u := &e.URLs[i]
			slot := strconv.Itoa(i + 1)
			rowKey := strconv.FormatUint(e.urlRowKeys[i], 10)
			ui.Column(c.Key("url-rule-"+rowKey)).Gap(7).Padding(10, 12).Border(1, p.line).Background(p.surface).Radius(svRadiusControl).AlignItems(ui.Stretch).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					currentLabel := urlRuleLabel(u.Match)
					options := urlRuleLabels
					if !slices.Contains(urlRuleCodes, u.Match) {
						options = append([]string{currentLabel}, urlRuleLabels...)
					}
					selected := currentLabel
					if svSelect(c.Key("url-mode-"+rowKey), &selected, options).Label("规则 " + slot + " 匹配模式").Width(144).Changed() {
						if idx := slices.Index(urlRuleLabels, selected); idx >= 0 {
							u.Match = urlRuleCodes[idx]
							a.touch(e)
						}
					}
					if svInput(c.Key("url-val-"+rowKey), &u.Value).Placeholder("https://example.com").Label("匹配网址 " + slot).Grow(1).MinWidth(0).Changed() {
						a.touch(e)
					}
					if iconButton(c, "trash-2", "删除匹配网址 "+slot).TextColor(p.danger).Clicked() {
						removeIdx = i
					}
				})
				if !slices.Contains(urlRuleCodes, u.Match) {
					ui.Text(c, "此条为已有规则，未修改时原样保留，暂不参与匹配判断。").FontSize(11).TextColor(p.muted)
				}
			})
		}
		if removeIdx >= 0 {
			e.URLs = slices.Delete(e.URLs, removeIdx, removeIdx+1)
			e.urlRowKeys = slices.Delete(e.urlRowKeys, removeIdx, removeIdx+1)
			a.touch(e)
		}
		if e.urlRuleMode == "" {
			e.urlRuleMode = urlRuleLabels[0]
		}
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			svSelect(c, &e.urlRuleMode, urlRuleLabels).Label("新网址匹配模式").Width(136)
			if svButton(c, "添加匹配网址").Disabled(len(e.URLs) >= 32).Clicked() {
				idx := max(0, slices.Index(urlRuleLabels, e.urlRuleMode))
				initial := ""
				if len(e.URLs) == 0 && e.Login != nil && strings.TrimSpace(e.Login.URL) != "" {
					initial = strings.TrimSpace(e.Login.URL)
				}
				e.URLs = append(e.URLs, r.URLRule{Value: initial, Match: urlRuleCodes[idx]})
				e.ensureURLRowKeys()
				a.touch(e)
			}
		})
		if len(e.URLs) > 0 {
			ui.Collapsible(c, "测试网址匹配", &a.urlPreviewOpen, func() {
				a.urlMatchPreviewBox(c, e)
			})
		}
	})
}

func (a *application) readURLRules(c *ui.Context, e *entry) {
	if e.Kind != "login" || len(e.URLs) == 0 {
		return
	}
	p := a.palette
	ui.Column(c.Key("read-url-rules")).Gap(8).AlignItems(ui.Stretch).Children(func() {
		svSectionHeader(c, "globe", fmt.Sprintf("匹配网址与规则 (%d)", len(e.URLs)), nil)
		svFieldGroup(c, p, func() {
			for i, u := range e.URLs {
				slot := strconv.Itoa(i + 1)
				last := i == len(e.URLs)-1
				row := ui.Row(c.Key("read-url-"+slot)).Label("匹配网址:"+slot).MinHeight(46).Padding(8, 0).Gap(10).AlignItems(ui.Center)
				if !last {
					row.Border(1, p.line).BorderWidth(0, 0, 1, 0)
				}
				row.Children(func() {
					svBadge(c, urlRuleLabel(u.Match), p.muted, p.surface, p.line)
					ui.Text(c, u.Value).Grow(1).MinWidth(0).FontSize(13).Selectable()
					if u.Value != "" {
						a.svCopyButton(c, "url-rule-"+slot, "复制匹配网址 "+slot, func() { a.copy(c, u.Value) })
					}
				})
			}
		})
		ui.Collapsible(c, "测试网址匹配", &a.urlPreviewOpen, func() {
			a.urlMatchPreviewBox(c, e)
		})
	})
}

func (a *application) urlMatchPreviewBox(c *ui.Context, e *entry) {
	if len(e.URLs) == 0 {
		return
	}
	p := a.palette
	ui.Column(c).Gap(8).Padding(12).Background(p.surface).Border(1, p.line).Radius(svRadiusControl).AlignItems(ui.Stretch).Children(func() {
		ui.Text(c, "输入任意网页地址，实时检查会命中哪条规则（不读取密码）。").FontSize(12).TextColor(p.muted)
		svInput(c.Key("url-preview-"+e.ID), &e.urlPreview).Placeholder("例如 https://sub.example.com/login").Label("测试匹配网址")
		if strings.TrimSpace(e.urlPreview) == "" {
			return
		}
		res := urlmatch.Evaluate(e.urlPreview, e.URLs)
		if res.TargetErr != nil {
			ui.Text(c, "网址格式无效：请输入完整的 http:// 或 https:// 网址（不含账号信息）").FontSize(12).TextColor(p.danger)
			return
		}
		if res.Candidate {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				svBadge(c, fmt.Sprintf("命中 %d 条规则", len(res.MatchedIndexes)), p.success, p.successBG, p.successBorder)
				ui.Text(c, "可作为该网页的匹配候选").FontSize(12).TextColor(p.muted)
			})
		} else {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				svBadge(c, "未命中", p.muted, p.alternate, p.line)
				ui.Text(c, "当前启用规则均未匹配此网址").FontSize(12).TextColor(p.muted)
			})
		}
		for _, rr := range res.Rules {
			statusText := "未命中"
			fg, bg, border := p.muted, p.alternate, p.line
			switch rr.Status {
			case urlmatch.StatusMatch:
				statusText = "命中"
				fg, bg, border = p.success, p.successBG, p.successBorder
			case urlmatch.StatusDisabled:
				statusText = "已停用"
			case urlmatch.StatusNotEvaluated:
				statusText = "未参与"
			case urlmatch.StatusInvalidRule:
				statusText = "规则无效"
				fg, bg, border = p.danger, p.dangerBG, p.dangerBorder
			}
			ui.Row(c.Key(fmt.Sprintf("url-res-%d", rr.Index))).Gap(8).AlignItems(ui.Center).Children(func() {
				svBadge(c, statusText, fg, bg, border)
				ui.Text(c, rr.Rule.Value).FontSize(12).Bold().TextColor(p.ink).SingleLine()
				ui.Text(c, rr.Reason).FontSize(12).TextColor(p.muted).Grow(1).SingleLine()
			})
		}
	})
}
