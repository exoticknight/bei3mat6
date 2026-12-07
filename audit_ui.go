package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"bei3mat6.mygo/internal/audit"
	s "bei3mat6.mygo/internal/vaultstore"
	wire "bei3mat6.mygo/internal/workerwire"
	"github.com/egoist/mygo/ui"
)

type auditState struct {
	open         bool
	running      bool
	done         bool
	returnBanner bool
	revision     uint64
	omitted      uint32
	stop         *atomic.Bool
	processed    uint32
	total        uint32
	findings     []wire.AuditFinding
	err          string
	serial       uint64
}

func (a *application) cancelAudit() {
	a.audit.serial++
	if a.audit.stop != nil {
		a.audit.stop.Store(true)
		a.audit.stop = nil
	}
	if a.audit.running {
		a.audit.err = "安全检查已取消"
	}
	a.audit.running = false
	a.audit.done = false
}

func (a *application) clearAuditState() {
	a.cancelAudit()
	a.audit.open = false
	a.audit.returnBanner = false
	a.audit.processed = 0
	a.audit.total = 0
	a.audit.findings = nil
	a.audit.err = ""
}

func (a *application) startAudit() {
	if !a.ready || a.worker == nil || a.blockWritesDuringSummaryScan() {
		return
	}
	if a.waitForDraft(func() { a.startAudit() }) {
		return
	}
	a.cancelAudit()
	a.audit.open = true
	a.audit.returnBanner = false
	a.audit.running = true
	a.audit.revision = a.state.Revision
	a.audit.omitted = 0
	a.audit.processed = 0
	a.audit.total = 0
	a.audit.findings = nil
	a.audit.err = ""

	c, g, rev, serial := a.worker, a.generation, a.state.Revision, a.audit.serial
	stop := &atomic.Bool{}
	a.audit.stop = stop

	go func() {
		// Use short per-RPC contexts instead of a user-cancelled context so cancelling
		// the audit never triggers process.Guard(ctx) to kill the vault worker.
		beginCtx, beginCancel := context.WithTimeout(context.Background(), 30*time.Second)
		total, err := c.AuditBegin(beginCtx, rev, serial)
		beginCancel()
		if err != nil {
			a.post(func() {
				if !a.accept(g, c) || a.audit.serial != serial {
					return
				}
				a.audit.running = false
				a.audit.stop = nil
				a.audit.err = "启动安全检查失败：" + err.Error()
			})
			return
		}
		defer func() {
			if stop.Load() {
				cancelCtx, cancelDone := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancelDone()
				_ = c.AuditCancel(cancelCtx, serial)
			}
		}()
		if stop.Load() {
			return
		}
		a.post(func() {
			if !a.accept(g, c) || a.audit.serial != serial {
				return
			}
			a.audit.total = total
		})
		for {
			if stop.Load() {
				return
			}
			stepCtx, stepCancel := context.WithTimeout(context.Background(), 30*time.Second)
			prog, err := c.AuditStep(stepCtx, rev, serial, 32)
			stepCancel()
			if err != nil {
				a.post(func() {
					if !a.accept(g, c) || a.audit.serial != serial {
						return
					}
					a.audit.running = false
					a.audit.stop = nil
					if errors.Is(err, s.ErrConflict) {
						a.audit.err = "资料库已修改，请重新开始安全检查"
					} else {
						a.audit.err = "安全检查中断：" + err.Error()
					}
				})
				return
			}
			a.post(func() {
				if !a.accept(g, c) || a.audit.serial != serial {
					return
				}
				a.audit.processed = prog.Processed
				a.audit.total = prog.Total
				if prog.Done {
					a.audit.running = false
					a.audit.stop = nil
					if a.state.Revision != rev {
						a.audit.err = "资料库已修改，请重新开始安全检查"
						return
					}
					a.audit.done = true
					a.audit.omitted = prog.Omitted
					a.audit.findings = prog.Findings
					a.status = fmt.Sprintf("安全检查完成：扫描 %d 条资料，发现 %d 条待处理项", prog.Total, uint64(len(prog.Findings))+uint64(prog.Omitted))
				}
				if a.win != nil {
					a.win.Invalidate()
				}
			})
			if prog.Done {
				return
			}
		}
	}()
}

func (a *application) auditView(c *ui.Context) {
	p := a.palette
	findings, current := a.audit.findings, a.audit.done && a.audit.revision == a.state.Revision
	if !current {
		findings = nil
	}
	var weak, reused, httpCount, no2FA, expired, unknownExpiry int
	for _, f := range findings {
		if f.Flags&audit.FlagWeakPassword != 0 {
			weak++
		}
		if f.Flags&audit.FlagReusedPassword != 0 {
			reused++
		}
		if f.Flags&audit.FlagHTTPURL != 0 {
			httpCount++
		}
		if f.Flags&audit.FlagMissing2FA != 0 {
			no2FA++
		}
		if f.Flags&wire.AuditFlagExpiredCard != 0 {
			expired++
		}
		if f.Flags&wire.AuditFlagUnknownExpiry != 0 {
			unknownExpiry++
		}
	}
	titleByID := map[string]string{}
	for _, e := range a.entries {
		titleByID[e.ID] = e.Title
	}
	ui.Column(c).Grow(1).MinWidth(0).MinHeight(0).AlignItems(ui.Stretch).Background(p.surface).Children(func() {
		ui.Column(c).Padding(20, 28, 14).AlignItems(ui.Stretch).Border(1, p.line).BorderWidth(0, 0, 1, 0).Children(func() {
			ui.Row(c).MaxWidth(820).Gap(10).AlignItems(ui.Center).Children(func() {
				if iconButton(c, "back", "返回资料").Clicked() {
					a.audit.open = false
				}
				ui.Box(c).TextColor(p.accent).Children(func() { nativeIcon(c, "shield", 20) })
				ui.Text(c, "安全中心").FontSize(22).Bold().Grow(1)
				if a.audit.running {
					if svCompactButton(c, "取消检查").Clicked() {
						a.cancelAudit()
						a.notify(statusInfo, "已取消安全检查")
					}
				} else {
					if svCompactPrimaryButton(c, "重新扫描").Label("开始检查").Clicked() {
						a.startAudit()
					}
				}
			})
		})
		ui.Scroll(c.Key("audit-findings")).Grow(1).MinHeight(0).Children(func() {
			ui.Column(c).Padding(20, 28, 32).AlignItems(ui.Stretch).Children(func() {
				ui.Column(c).MaxWidth(820).Gap(16).AlignItems(ui.Stretch).Children(func() {
					ui.Text(c, "在隔离进程中检查登录资料与银行卡健康状态，不导出或留存密码副本。").FontSize(13).TextColor(p.muted)
					if a.audit.running {
						ui.Column(c).Padding(14, 16).Gap(8).Radius(svRadiusCard).Background(p.infoBG).Border(1, p.infoBorder).AlignItems(ui.Stretch).Children(func() {
							ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
								ui.Spinner(c).Size(16, 16)
								ui.Text(c, fmt.Sprintf("正在后台扫描：%d / %d", a.audit.processed, a.audit.total)).FontSize(13).TextColor(p.info)
							})
							if a.audit.total > 0 {
								ui.Progress(c, float64(a.audit.processed)/float64(a.audit.total)).Height(6)
							}
						})
					}
					if a.audit.err != "" {
						a.svBanner(c, statusError, a.audit.err, "", nil)
					}
					if a.audit.done && !current {
						a.svBanner(c, statusWarn, "资料库已修改，请重新扫描以刷新结果。", "重新扫描", func() { a.startAudit() })
					}
					if current {
						toggleFilter := func(k string) {
							if a.auditFilter == k {
								a.auditFilter = ""
							} else {
								a.auditFilter = k
							}
						}
						ui.Row(c).Gap(10).Wrap().Children(func() {
							a.svMetricCard(c, "weak", "弱口令", weak, a.auditFilter == "weak", p.danger, p.dangerBG, p.dangerBorder, func() { toggleFilter("weak") })
							a.svMetricCard(c, "reused", "密码复用", reused, a.auditFilter == "reused", p.warning, p.warningBG, p.warningBorder, func() { toggleFilter("reused") })
							a.svMetricCard(c, "http", "HTTP 网址", httpCount, a.auditFilter == "http", p.warning, p.warningBG, p.warningBorder, func() { toggleFilter("http") })
							a.svMetricCard(c, "no2fa", "未配 2FA", no2FA, a.auditFilter == "no2fa", p.info, p.infoBG, p.infoBorder, func() { toggleFilter("no2fa") })
							a.svMetricCard(c, "expired", "银行卡过期", expired, a.auditFilter == "expired", p.danger, p.dangerBG, p.dangerBorder, func() { toggleFilter("expired") })
							a.svMetricCard(c, "unknown", "有效期需核对", unknownExpiry, a.auditFilter == "unknown", p.warning, p.warningBG, p.warningBorder, func() { toggleFilter("unknown") })
						})
					}
					if current && a.audit.omitted > 0 {
						a.svBanner(c, statusWarn, fmt.Sprintf("另有 %d 条待处理项未列出", a.audit.omitted), "", nil)
					}
					if current && a.audit.total == 0 {
						a.svBanner(c, statusInfo, "没有可检查的活动登录资料或银行卡。", "", nil)
					} else if current && a.audit.omitted == 0 && len(findings) == 0 {
						a.svBanner(c, statusSuccess, "检查完成，未发现安全风险项。", "", nil)
					}

					visibleFindings := 0
					ui.Column(c).Gap(8).AlignItems(ui.Stretch).Children(func() {
						for _, item := range findings {
							if a.auditFilter != "" {
								match := (a.auditFilter == "weak" && item.Flags&audit.FlagWeakPassword != 0) ||
									(a.auditFilter == "reused" && item.Flags&audit.FlagReusedPassword != 0) ||
									(a.auditFilter == "http" && item.Flags&audit.FlagHTTPURL != 0) ||
									(a.auditFilter == "no2fa" && item.Flags&audit.FlagMissing2FA != 0) ||
									(a.auditFilter == "expired" && item.Flags&wire.AuditFlagExpiredCard != 0) ||
									(a.auditFilter == "unknown" && item.Flags&wire.AuditFlagUnknownExpiry != 0)
								if !match {
									continue
								}
							}
							visibleFindings++
							idHex := hex.EncodeToString(item.ID[:])
							title := titleByID[idHex]
							if title == "" {
								title = shortID(idHex)
							}
							ui.Row(c.Key("af-"+idHex)).Padding(12, 16).Gap(12).Radius(svRadiusCard).Border(1, p.line).Background(p.alternate).AlignItems(ui.Center).Children(func() {
								ui.Column(c).Grow(1).Gap(6).Children(func() {
									ui.Text(c, title).FontSize(14).Bold()
									ui.Row(c).Gap(6).Wrap().Children(func() {
										if item.Flags&audit.FlagWeakPassword != 0 {
											svBadge(c, "弱口令", p.danger, p.dangerBG, p.dangerBorder)
										}
										if item.Flags&audit.FlagReusedPassword != 0 {
											svBadge(c, fmt.Sprintf("密码复用 #%d", item.ReuseGroup), p.warning, p.warningBG, p.warningBorder)
										}
										if item.Flags&audit.FlagHTTPURL != 0 {
											svBadge(c, "HTTP 明文网址", p.warning, p.warningBG, p.warningBorder)
										}
										if item.Flags&audit.FlagMissing2FA != 0 {
											svBadge(c, "未关联 2FA", p.info, p.infoBG, p.infoBorder)
										}
										if item.Flags&wire.AuditFlagExpiredCard != 0 {
											svBadge(c, "银行卡已过期", p.danger, p.dangerBG, p.dangerBorder)
										}
										if item.Flags&wire.AuditFlagUnknownExpiry != 0 {
											svBadge(c, "有效期需核对", p.warning, p.warningBG, p.warningBorder)
										}
									})
								})
								if svCompactButton(c.Key("open-af-"+idHex), "前往修复 →").Clicked() {
									a.audit.open = false
									a.audit.returnBanner = true
									a.navigate("related:" + idHex)
								}
							})
						}
					})
					if current && a.auditFilter != "" && len(findings) > 0 && visibleFindings == 0 {
						a.svBanner(c, statusInfo, "当前筛选类别下暂无待处理项。", "查看全部", func() {
							a.auditFilter = ""
						})
					}
				})
			})
		})
	})
}
