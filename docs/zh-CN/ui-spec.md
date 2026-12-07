<!-- mode: reference -->

# Steel Vault 界面规格

`bei3mat6` 在 Windows、macOS、Linux 及未来移动端采用统一的 **Steel Vault** 设计语言。它结合钢蓝明暗表面层级与专业密码管理器信息密度：高扫视效率、一键复制、分组凭证卡片，以及基于 MyGo v0.8.3 的原生浮层与弹窗。

## 设计令牌

### 表面与语义色

| 令牌 | 浅色 Light | 深色 Dark | 用途 |
|---|---|---|---|
| `BgCanvas` | `#EDF1F6` | `#0F1720` | 应用底层与欢迎页底板 |
| `BgSidebar` | `#F4F7FA` | `#151F2B` | 左侧导航栏与次级工具栏 |
| `BgSurface` | `#FFFFFF` | `#1B2532` | 条目列表、详情主面与中心页容器 |
| `BgSubtle` | `#F6F9FC` | `#212E3E` | `FieldGroup` 凭证卡片与动态口令卡 |
| `BgElevated` | `#FFFFFF` | `#243344` | 模态框、下拉菜单与 Toast 浮层 |
| `BgHover` | `#ECF2F8` | `#273748` | 列表行与图标按钮悬停 |
| `BgSelected` | `#E3EDF7` | `#2B3F54` | 当前导航项与选中列表行 |
| `BorderSubtle` | `#E2E8F0` | `#2C3B4D` | 区域分隔与字段组内细线 |
| `BorderStrong` | `#C7D3E0` | `#43566B` | 输入框、按钮与浮层描边 |
| `TextPrimary` | `#162A3A` | `#F1F5FA` | 标题、字段值与正文 |
| `TextSecondary` | `#4C6073` | `#B2C2D2` | 字段标签、副标题与说明 |
| `TextTertiary` | `#74879B` | `#7F93A8` | 时间戳、占位符与计数 |
| `Accent` | `#2B5B84` | `#8CB8DC` | 主操作、焦点环与激活标识 |
| `AccentText` | `#FFFFFF` | `#0F1F2E` | 主按钮前景色 |
| `Success` | `#1E7A4C` / `#EBF7F0` | `#6ED19B` / `#183427` | 复制对勾、保存成功与强密码 |
| `Warning` | `#9A5808` / `#FFF6E5` | `#F2BC5A` / `#382D1B` | 动态口令临期（≤5秒）、未保存与备份超期 |
| `Danger` | `#B4342E` / `#FDEEEC` | `#F3968E` / `#3E252A` | 破坏性操作、明文风险警示与错误 |

### 排版、间距与密度

- **字阶**：`OTPDisplay` 36 DIP 粗体、`PageTitle` 24 DIP 粗体、`SectionTitle` 16 DIP 粗体、`Body` 14 DIP、`Caption` 12 DIP、`Micro` 11 DIP。
- **间距**：`4 / 8 / 12 / 16 / 20 / 24 / 32` DIP。**圆角**：`6`（列表行）、`8`（输入/按钮）、`10`（`FieldGroup`/TOTP/指标卡）、`12`（弹窗/浮层/Toast）、`999`（徽章胶囊）。
- **密度**：桌面控件采用 36–38 DIP 输入与按钮、32 DIP 图标按钮、32 DIP 导航项、58 DIP 列表行；未来移动端触控热区在同一组件树下切换为 44–48 DIP。

## 响应式断点

| 断点 | 宽度 | 布局形态 |
|---|---|---|
| **宽屏桌面** | `>= 1120 DIP` | 可调三栏 `Split`（侧栏 200、列表 304、详情自适应且最大阅读宽 760 DIP） |
| **紧凑桌面** | `760 - 1119 DIP` | 紧凑三栏（侧栏 180、列表 264、详情自适应） |
| **窄窗 / 平板** | `560 - 759 DIP` | 列表与详情堆栈切换并保留返回入口；侧栏收进抽屉 |
| **移动端（规划中）** | `< 560 DIP` | 单栏堆栈 + 底部 4 Tab 栏；浮层映射为底部 Sheet |

## 信息架构

- **顶栏（52 DIP）**：品牌名、资料库切换 `PopoverMenuButton`（当前库摘要、最近库、打开/新建、区域截图）、密码生成器快捷按钮、外观切换与锁定按钮。合成模式仅显示紧凑角标，不再占用底部灰条。
- **左侧栏**：
  - 视图：全部资料、收藏、最近使用。
  - 分类：密码、动态口令（独立 `timer` 图标）、文本、银行卡、电话。
  - 整理：可折叠标签筛选（含计数）、归档、回收站。
  - 底部三大唯一中心：**安全中心**（健康检查）、**数据与迁移**（3 Tab：备份与恢复 / 导入 / 导出）、**设置**（3 Tab：通用与外观 / 安全与锁定 / 主密码与恢复码）。

## 工作台与任务视图

- **中栏列表**：原生 `SearchField`、「+ 新建」`PopoverMenuButton`（5 类资料）、排序下拉、58 DIP 列表行（带图标底块、同源于索引帧的副标题、无副标题时标题垂直居中、附件与收藏微标，以及右键 `ContextMenuBase`）。
- **阅读详情**：Sticky 顶栏（类型胶囊、收藏、编辑、`...` `PopoverMenuButton` 用于归档/回收站/还原/彻底删除）、`FieldGroup` 凭证卡片（值允许换行并 `Selectable()`）、`CopyButton` 就地对勾反馈、秘密 15 秒自动隐藏、TOTP 圆环卡与非临期底行提示、可点击筛选的标签胶囊、折叠式网址匹配测试、紧凑附件列表与内建图片预览、折叠历史时间线。
- **编辑详情**：Sticky 顶栏（未保存点、取消、保存）、密码强度条 `Meter` + 内联生成器 `Popover`、`TokenField` 标签输入，以及自定义字段、网址规则与关联资料的紧凑行式编辑。
- **弹窗与中心页**：未保存离开确认、破坏性确认与草稿恢复均在工作台之上通过 `DialogBase` / `Modal` 呈现；欢迎/解锁/创建页采用居中 460 DIP 卡片并支持最近库一键解锁。

## 反馈体系与快捷键

- 用强类型状态级别（`info`、`success`、`warn`、`error`）与非阻塞 `ToastViewportBase` 替代字符串错误猜测。Toast 绝不携带明文秘密。
- 快捷键（macOS 为 `Cmd`，Windows/Linux 为 `Ctrl`）：`Cmd/Ctrl+F` 搜索、`Cmd/Ctrl+N` 新建菜单、`Cmd/Ctrl+E` 编辑、`Cmd/Ctrl+S` 保存、`Cmd/Ctrl+L` 锁定、`Esc` 依次关闭浮层/弹窗/编辑/搜索、`Up/Down` 切换列表、`Enter` 解锁或打开。

## 条目类型与索引帧契约

每条资料的加密索引帧（`EntrySummary`）统一存储 `Title`、`Subtitle`、`Keywords`、`Tags` 与 `Kind`。中栏列表与顶部搜索共同读取 `recordcodec.SummaryIndex` 产出的同一份索引数据，确保点击前后副标题绝不跳变、列表所见即可搜。

| 类型 | 秘密字段（仅按需读取） | `Subtitle`（列表第二行） | `Keywords`（补充搜索词） | 表单轻微提示 |
| --- | --- | --- | --- | --- |
| `login` | `Password` | `Username`（为空时显示 `URL` 域名） | `URL` | 账号、网站标注提示 |
| `totp` | `Secret` | `Provider · Account` | `URL` | 服务、账号标注提示 |
| `card` | `Number`、`CVV` | `Issuer`（发卡行） | *（留空）* | 发卡行标注提示 |
| `phone` | `Number` | `Carrier`（运营商） | *（留空）* | 运营商标注提示 |
| `text` | *（正文不进索引帧）* | *（留空；有标签时显示 `#标签`）* | *（留空）* | *（无）* |

未来新增条目类型时遵循以下清单：

1. 秘密字段绝不写入 `EntrySummary`，保持按需解密或复制。
2. 在 `recordcodec.SummaryIndex` 中仅挑选 1 个高区分度非秘密字段作为 `Subtitle`，按需补充 `Keywords`。
3. 在 `entry_ui.go` 中为参与索引的字段加上轻微提示，并同步更新 `docs/en/`、`docs/zh-CN/`、`docs/ja/` 三语表格。
