package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"bei3mat6.mygo/internal/generator"
	wire "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo/ui"
)

type generatedItem struct {
	Kind  string
	Value string
	At    time.Time
}

type generatorState struct {
	open      bool
	tab       string // "password", "passphrase", "username"
	pwOpt     generator.PasswordOptions
	pwLenText string
	ppOpt     generator.PassphraseOptions
	ppWords   string
	unOpt     generator.UsernameOptions
	unLenText string
	lastKind  string
	lastValue string
	history   []generatedItem
	status    string
}

func defaultGeneratorState() generatorState {
	pw := generator.DefaultPasswordOptions()
	pp := generator.DefaultPassphraseOptions()
	un := generator.DefaultUsernameOptions()
	return generatorState{
		tab:       "password",
		pwOpt:     pw,
		pwLenText: strconv.Itoa(pw.Length),
		ppOpt:     pp,
		ppWords:   strconv.Itoa(pp.Words),
		unOpt:     un,
		unLenText: strconv.Itoa(un.Length),
	}
}

func (g *generatorState) init() {
	if g.tab == "" {
		*g = defaultGeneratorState()
	}
}

func (g *generatorState) record(kind, value string) {
	g.lastKind = kind
	g.lastValue = value
	if len(g.history) == 20 {
		g.history = g.history[:19]
	}
	g.history = append(g.history, generatedItem{})
	copy(g.history[1:], g.history)
	g.history[0] = generatedItem{Kind: kind, Value: value, At: time.Now()}
}

func (g *generatorState) clear() {
	g.lastKind = ""
	g.lastValue = ""
	g.unOpt.BaseEmail = ""
	for i := range g.history {
		g.history[i].Value = ""
	}
	g.history = nil
	g.open = false
	g.status = ""
}

func (g *generatorState) passwordOptions(minLength int) (generator.PasswordOptions, error) {
	g.init()
	n, err := strconv.Atoi(g.pwLenText)
	if err != nil || n < minLength || n > 128 {
		return generator.PasswordOptions{}, fmt.Errorf("密码长度须为 %d–128 的整数", minLength)
	}
	opt := g.pwOpt
	opt.Length = n
	if opt.Lower {
		opt.MinLower = 1
	} else {
		opt.MinLower = 0
	}
	if opt.Upper {
		opt.MinUpper = 1
	} else {
		opt.MinUpper = 0
	}
	if opt.Digits {
		opt.MinDigits = 1
	} else {
		opt.MinDigits = 0
	}
	if opt.Symbols {
		opt.MinSymbols = 1
	} else {
		opt.MinSymbols = 0
	}
	return opt, nil
}

type generatorPanelOptions struct {
	palette      visualPalette
	minLength    int
	copyResult   func(*ui.Context, string)
	apply        func(kind, value string)
	passwordOnly bool
	applyLabel   string
}

func (g *generatorState) panel(c *ui.Context, options generatorPanelOptions) {
	g.init()
	p := options.palette
	ui.Column(c).Gap(12).Padding(14).Background(p.alternate).Radius(svRadiusCard).Border(1, p.line).AlignItems(ui.Stretch).Children(func() {
		if !options.passwordOnly {
			tabCodes := []string{"password", "passphrase", "username"}
			tabIdx := 0
			for i, code := range tabCodes {
				if g.tab == code {
					tabIdx = i
				}
			}
			if ui.Segmented(c.Key("gen-mode"), &tabIdx, "随机密码", "口令短语", "用户名").Label("生成模式").Changed() {
				g.tab = tabCodes[tabIdx]
				g.lastKind, g.lastValue, g.status = "", "", ""
			}
		} else {
			g.tab = "password"
		}

		switch g.tab {
		case "password":
			g.passwordPanel(c, options)
		case "passphrase":
			ui.Row(c).Gap(8).Wrap().AlignItems(ui.Center).Children(func() {
				label(c, "词数 (3–12)")
				svInput(c.Key("gen-pp-words"), &g.ppWords).Label("短语词数").Width(64)
				label(c, "分隔符")
				svCompactSelect(c.Key("gen-pp-sep"), &g.ppOpt.Separator, []string{"-", " ", ".", "_"}).Label("短语分隔符").Width(72)
				svCheckbox(c.Key("gen-pp-cap"), &g.ppOpt.Capitalize, "首字母大写")
				svCheckbox(c.Key("gen-pp-num"), &g.ppOpt.IncludeNumber, "包含数字")
			})
			if svPrimaryButton(c, "生成口令短语").Clicked() {
				n, err := strconv.Atoi(g.ppWords)
				if err != nil {
					g.status = "词数须为 3–12 的整数"
					return
				}
				opt := g.ppOpt
				opt.Words = n
				val, err := generator.GeneratePassphrase(opt)
				if err != nil {
					g.status = err.Error()
					return
				}
				g.record("口令短语", val)
				g.status = "已生成口令短语"
			}
		case "username":
			modeLabels := []string{"双词+数字", "加号邮箱别名", "随机账号"}
			modeCodes := []string{"word_number", "plus_alias", "random_handle"}
			cur := modeLabels[0]
			for i, code := range modeCodes {
				if g.unOpt.Mode == code {
					cur = modeLabels[i]
				}
			}
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				label(c, "规则")
				if svSelect(c.Key("gen-un-mode"), &cur, modeLabels).Label("用户名规则").Width(140).Changed() {
					for i, lbl := range modeLabels {
						if lbl == cur {
							g.unOpt.Mode = modeCodes[i]
						}
					}
				}
				if g.unOpt.Mode == "plus_alias" {
					svInput(c.Key("gen-un-email"), &g.unOpt.BaseEmail).Placeholder("base@example.com").Label("基础邮箱").Grow(1).MinWidth(0)
				} else if g.unOpt.Mode == "random_handle" {
					label(c, "长度")
					svInput(c.Key("gen-un-len"), &g.unLenText).Label("随机用户名长度").Width(64)
				} else {
					label(c, "分隔符")
					svSelect(c.Key("gen-un-sep"), &g.unOpt.Separator, []string{".", "_", "-", ""}).Label("用户名分隔符").Width(72)
				}
			})
			if svPrimaryButton(c, "生成用户名").Clicked() {
				opt := g.unOpt
				if opt.Mode == "random_handle" {
					n, err := strconv.Atoi(g.unLenText)
					if err != nil {
						g.status = "随机用户名长度须为 8–24 的整数"
						return
					}
					opt.Length = n
				}
				val, err := generator.GenerateUsername(opt)
				if err != nil {
					g.status = err.Error()
					return
				}
				g.record("用户名", val)
				g.status = "已生成用户名"
			}
		}

		if g.tab != "password" {
			g.generatorResult(c, options, false)
		}

		if !options.passwordOnly && len(g.history) > 0 {
			divider(c)
			historyTitle := fmt.Sprintf("本次生成历史 (%d)", len(g.history))
			if options.apply != nil {
				historyTitle = fmt.Sprintf("本次会话生成历史 (%d · 锁库清空)", len(g.history))
			}
			svSectionHeader(c, "history", historyTitle, nil)
			ui.Column(c).Gap(6).AlignItems(ui.Stretch).Children(func() {
				for i, item := range g.history {
					if i >= 5 {
						break
					}
					it := item
					ui.Row(c.Key(fmt.Sprintf("gen-hist-%d", i))).Padding(6, 10).Gap(8).Radius(svRadiusControl).Background(p.surface).Border(1, p.line).AlignItems(ui.Center).Children(func() {
						svBadge(c, it.Kind, p.muted, p.alternate, p.line)
						ui.Text(c, it.Value).FontSize(12).Selectable().Grow(1).MinWidth(0).SingleLine()
						ui.Text(c, it.At.Format("15:04:05")).FontSize(11).TextColor(p.tertiary).SingleLine()
						if options.copyResult != nil && iconButton(c, "copy", fmt.Sprintf("复制历史 %d", i+1)).Clicked() {
							options.copyResult(c, it.Value)
						}
					})
				}
			})
		}
		if g.status != "" {
			ui.Text(c, g.status).FontSize(12).TextColor(p.muted)
		}
	})
}

func (g *generatorState) passwordPanel(c *ui.Context, options generatorPanelOptions) {
	p := options.palette
	if g.lastKind != "密码" && g.status == "" {
		g.refreshPassword(options.minLength, false)
	}
	g.generatorResult(c, options, true)
	if g.lastKind == "密码" && g.lastValue != "" {
		score := passwordStrength(g.lastValue)
		labels := []string{"较弱", "一般", "较强", "强"}
		fg, bg, border := p.danger, p.dangerBG, p.dangerBorder
		switch score {
		case 2:
			fg, bg, border = p.warning, p.warningBG, p.warningBorder
		case 3:
			fg, bg, border = p.info, p.infoBG, p.infoBorder
		case 4:
			fg, bg, border = p.success, p.successBG, p.successBorder
		}
		ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Progress(c, float64(score)/4).Height(6).Grow(1)
			svBadge(c, fmt.Sprintf("%s · %d 字符", labels[score-1], len(g.lastValue)), fg, bg, border)
		})
	}

	oldLength, oldOptions := g.pwLenText, g.pwOpt
	length, err := strconv.Atoi(g.pwLenText)
	if err != nil {
		length = options.minLength
	}
	sliderLength := float64(max(options.minLength, min(128, length)))
	ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
		label(c, "长度")
		if ui.Slider(c.Key("gen-pw-slider"), &sliderLength, float64(options.minLength), 128).
			Step(1).Label("密码长度滑块").Grow(1).MinWidth(0).Changed() {
			g.pwLenText = strconv.Itoa(int(sliderLength))
		}
		svInput(c.Key("gen-pw-len"), &g.pwLenText).Label("密码长度").Width(72)
	})
	enabled := 0
	for _, flag := range []bool{g.pwOpt.Lower, g.pwOpt.Upper, g.pwOpt.Digits, g.pwOpt.Symbols} {
		if flag {
			enabled++
		}
	}
	ui.Row(c).Gap(12).Wrap().Children(func() {
		svCheckbox(c.Key("gen-pw-lower"), &g.pwOpt.Lower, "小写").Disabled(enabled == 1 && g.pwOpt.Lower)
		svCheckbox(c.Key("gen-pw-upper"), &g.pwOpt.Upper, "大写").Disabled(enabled == 1 && g.pwOpt.Upper)
		svCheckbox(c.Key("gen-pw-digits"), &g.pwOpt.Digits, "数字").Disabled(enabled == 1 && g.pwOpt.Digits)
		svCheckbox(c.Key("gen-pw-sym"), &g.pwOpt.Symbols, "符号").Disabled(enabled == 1 && g.pwOpt.Symbols)
	})
	svCheckbox(c.Key("gen-pw-similar"), &g.pwOpt.ExcludeSimilar, "排除易混淆字符（如 0 / O、1 / l）")
	svCheckbox(c.Key("gen-pw-amb"), &g.pwOpt.ExcludeAmbiguous, "排除歧义符号（如括号、分号）")
	if oldLength != g.pwLenText || oldOptions != g.pwOpt {
		g.refreshPassword(options.minLength, false)
		c.After(time.Millisecond)
	}
}

func (g *generatorState) refreshPassword(minLength int, remember bool) {
	opt, err := g.passwordOptions(minLength)
	var value string
	if err == nil {
		value, err = generator.GeneratePassword(opt)
	}
	if err != nil {
		g.lastKind, g.lastValue = "", ""
		g.status = err.Error()
		return
	}
	if remember {
		g.record("密码", value)
	} else {
		g.lastKind, g.lastValue = "密码", value
	}
	g.status = ""
}

func (g *generatorState) generatorResult(c *ui.Context, options generatorPanelOptions, randomPassword bool) {
	if g.lastValue == "" && !randomPassword {
		return
	}
	p := options.palette
	ui.Row(c).Padding(10, 12).Gap(8).Radius(svRadiusControl).Background(p.surface).Border(1, p.line).AlignItems(ui.Center).Children(func() {
		if g.lastValue != "" {
			ui.Text(c, g.lastValue).FontSize(15).Bold().Selectable().Grow(1).MinWidth(0).SingleLine()
		} else {
			ui.Box(c).Grow(1)
		}
		if randomPassword && svCompactButton(c, "重新生成").Label("生成随机密码").Clicked() {
			g.refreshPassword(options.minLength, true)
			c.After(time.Millisecond)
		}
		if g.lastValue == "" {
			return
		}
		if options.copyResult != nil && svCompactButton(c, "复制结果").Clicked() {
			options.copyResult(c, g.lastValue)
		}
		applyLabel := options.applyLabel
		if applyLabel == "" {
			applyLabel = "填入" + g.lastTarget()
		}
		if options.apply != nil && svCompactPrimaryButton(c, applyLabel).Clicked() {
			options.apply(g.lastKind, g.lastValue)
		}
	})
}

// Offer the legacy-style indication as feedback about the visible result.
// The score is a heuristic, not an estimate of an attacker's search cost.
func passwordStrength(value string) int {
	score := 0
	for _, threshold := range []int{8, 12, 16} {
		if len(value) >= threshold {
			score++
		}
	}
	for _, class := range []string{
		"abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789",
		"!@#$%^&*()_+-=[]{}|;:,.<>?",
	} {
		if strings.ContainsAny(value, class) {
			score++
		}
	}
	switch {
	case score <= 2:
		return 1
	case score <= 4:
		return 2
	case score <= 6:
		return 3
	default:
		return 4
	}
}

func (g *generatorState) lastTarget() string {
	if g.lastKind == "用户名" {
		return "用户名"
	}
	return "密码"
}

func (a *application) ensureGeneratorInit() { a.gen.init() }

func (a *application) recordGenerated(kind, value string) { a.gen.record(kind, value) }

func (a *application) clearGeneratorHistory() {
	a.gen.clear()
	a.formGenerator.clear()
	a.generatedClipboardUsed = false
	a.closeGeneratorWindow()
}

func (a *application) currentPasswordOptions() (generator.PasswordOptions, error) {
	return a.gen.passwordOptions(8)
}

func (a *application) generatorPanel(c *ui.Context, e *entry) {
	options := generatorPanelOptions{
		palette: a.palette, minLength: 8, copyResult: a.copy,
	}
	if e != nil && e.Kind == "login" && e.Login != nil {
		options.apply = func(kind, value string) {
			if kind == "用户名" {
				e.Login.Username = value
			} else {
				e.Login.Password = value
				e.keepSecrets &^= wire.SecretPassword
			}
			a.touch(e)
			a.notify(statusSuccess, "已填入"+a.gen.lastTarget())
			a.gen.open = false
		}
	}
	a.generatorDialog(c, &a.gen, options, "关闭密码生成器")
}

func (a *application) masterGenerator(c *ui.Context, target *string) {
	if !a.formGenerator.open {
		if svCompactButton(c, "生成主密码").Clicked() {
			a.formGenerator = defaultGeneratorState()
			a.formGenerator.open = true
		}
		return
	}
	// Keep the result in the form until the user enters it again to confirm
	// and submits through the existing credentials workflow.
	a.generatorDialog(c.Key("master-generator"), &a.formGenerator, generatorPanelOptions{
		palette: a.palette, minLength: 15, passwordOnly: true, applyLabel: "填入新主密码",
		copyResult: func(_ *ui.Context, value string) {
			a.copyGenerated(a.win, &a.formGenerator, value, func() bool {
				return a.formGenerator.open && a.formGenerator.lastValue == value
			})
		},
		apply: func(_, value string) {
			*target = value
			a.formGenerator.status = "已填入新主密码，请在确认栏再次输入。"
		},
	}, "收起主密码生成器")
	if !a.formGenerator.open {
		a.formGenerator.clear()
	}
}

func (a *application) generatorDialog(c *ui.Context, state *generatorState, options generatorPanelOptions, closeLabel string) {
	width, height := c.Size()
	ui.DialogBase(c, &state.open, func(backdrop, panel ui.Element) {
		backdrop.Background(ui.RGBA(0, 0, 0, .40))
		panel.Width(min(590, width-36)).Height(min(576, height-36)).Padding(16).Radius(svRadiusModal).
			Background(a.palette.surface).Border(1, a.palette.line)
		ui.Column(c).Fill().Gap(12).Children(func() {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Box(c).TextColor(a.palette.accent).Children(func() { nativeIcon(c, "sparkles", 18) })
				ui.Text(c, "密码生成器").FontSize(18).Bold()
				ui.Box(c).Grow(1)
				if svCompactButton(c, "关闭").Label(closeLabel).Clicked() {
					state.open = false
				}
			})
			ui.Scroll(c).Grow(1).MinHeight(0).Children(func() {
				state.panel(c, options)
			})
		})
	})
}
