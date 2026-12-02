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
	divider(c)
	ui.Column(c).Gap(10).AlignItems(ui.Stretch).Children(func() {
		label(c, "匹配网址与规则")
		ui.Text(c, "主网址用于打开网页；此处规则用于判断填充候选（永不匹配仅停用本行）。").FontSize(12).TextColor(muted)
		removeIdx := -1
		for i := range e.URLs {
			u := &e.URLs[i]
			slot := strconv.Itoa(i + 1)
			rowKey := strconv.FormatUint(e.urlRowKeys[i], 10)
			ui.Column(c.Key("url-rule-"+rowKey)).Gap(7).Padding(10).Border(1, a.palette.line).Radius(6).AlignItems(ui.Stretch).Children(func() {
				ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
					currentLabel := urlRuleLabel(u.Match)
					options := urlRuleLabels
					if !slices.Contains(urlRuleCodes, u.Match) {
						options = append([]string{currentLabel}, urlRuleLabels...)
					}
					selected := currentLabel
					if ui.Select(c.Key("url-mode-"+rowKey), &selected, options).Label("规则 " + slot + " 匹配模式").Width(148).Changed() {
						if idx := slices.Index(urlRuleLabels, selected); idx >= 0 {
							u.Match = urlRuleCodes[idx]
							a.touch(e)
						}
					}
					if ui.TextInput(c.Key("url-val-"+rowKey), &u.Value).Placeholder("https://example.com").Label("匹配网址 " + slot).Grow(1).MinWidth(0).Changed() {
						a.touch(e)
					}
					if ui.Button(c, "移除").Label("删除匹配网址 " + slot).Clicked() {
						removeIdx = i
					}
				})
				if !slices.Contains(urlRuleCodes, u.Match) {
					ui.Text(c, "此条为已有规则，未修改时原样保留，暂不参与匹配判断。").FontSize(11).TextColor(muted)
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
		ui.Row(c).Gap(8).Children(func() {
			ui.Select(c, &e.urlRuleMode, urlRuleLabels).Label("新网址匹配模式").Width(136)
			if ui.Button(c, "添加匹配网址").Disabled(len(e.URLs) >= 32).Clicked() {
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
		a.urlMatchPreviewBox(c, e)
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
	ui.Column(c).Gap(6).Padding(10).Background(a.palette.alternate).Radius(6).AlignItems(ui.Stretch).Children(func() {
		ui.Text(c, "匹配预览（仅判断候选规则，不读取密码）").FontSize(12).TextColor(muted)
		ui.TextInput(c.Key("url-preview-"+e.ID), &e.urlPreview).Placeholder("输入测试网址，例如 https://sub.example.com/login").Label("测试匹配网址").Padding(8, 10)
		if strings.TrimSpace(e.urlPreview) == "" {
			return
		}
		res := urlmatch.Evaluate(e.urlPreview, e.URLs)
		if res.TargetErr != nil {
			ui.Text(c, "测试网址无效：请输入完整的 http/https 网址（不含账号信息）").FontSize(12).TextColor(a.palette.danger)
			return
		}
		if res.Candidate {
			ui.Text(c, fmt.Sprintf("命中候选（%d 条规则命中）· 实际填充仍须独立验证来源与权限", len(res.MatchedIndexes))).FontSize(12).Bold().TextColor(accent)
		} else {
			ui.Text(c, "未命中任何启用规则").FontSize(12).TextColor(muted)
		}
		for _, rr := range res.Rules {
			prefix := "未命中"
			color := muted
			switch rr.Status {
			case urlmatch.StatusMatch:
				prefix = "命中"
				color = accent
			case urlmatch.StatusDisabled:
				prefix = "已停用"
			case urlmatch.StatusNotEvaluated:
				prefix = "未参与"
			case urlmatch.StatusInvalidRule:
				prefix = "规则无效"
				color = a.palette.danger
			}
			ui.Text(c, fmt.Sprintf("#%d [%s] %s — %s", rr.Index+1, prefix, rr.Rule.Value, rr.Reason)).FontSize(12).TextColor(color)
		}
	})
}
