<!-- mode: reference -->

# Steel Vault UI specification

`bei3mat6` uses the **Steel Vault** design language across Windows, macOS, Linux, and future mobile clients. It pairs a steel-blue light/dark surface hierarchy with password-manager density: fast scanning, one-click copying, grouped credential cards, and native popovers/modals built on MyGo v0.8.3.

## Design tokens

### Surface and semantic colors

| Token | Light | Dark | Role |
|---|---|---|---|
| `BgCanvas` | `#EDF1F6` | `#0F1720` | App canvas and welcome backdrop |
| `BgSidebar` | `#F4F7FA` | `#151F2B` | Navigation sidebar and secondary toolbars |
| `BgSurface` | `#FFFFFF` | `#1B2532` | Entry list, detail surface, center shells |
| `BgSubtle` | `#F6F9FC` | `#212E3E` | `FieldGroup` credential cards and TOTP card |
| `BgElevated` | `#FFFFFF` | `#243344` | Modals, popover menus, toast overlays |
| `BgHover` | `#ECF2F8` | `#273748` | Row and icon button hover |
| `BgSelected` | `#E3EDF7` | `#2B3F54` | Active navigation and selected entry row |
| `BorderSubtle` | `#E2E8F0` | `#2C3B4D` | Pane dividers and internal field separators |
| `BorderStrong` | `#C7D3E0` | `#43566B` | Inputs, buttons, elevated surfaces |
| `TextPrimary` | `#162A3A` | `#F1F5FA` | Titles, field values, body text |
| `TextSecondary` | `#4C6073` | `#B2C2D2` | Field labels, subtitles, descriptions |
| `TextTertiary` | `#74879B` | `#7F93A8` | Timestamps, placeholders, counts |
| `Accent` | `#2B5B84` | `#8CB8DC` | Primary actions, focus rings, active indicators |
| `AccentText` | `#FFFFFF` | `#0F1F2E` | Primary button foreground |
| `Success` | `#1E7A4C` / `#EBF7F0` | `#6ED19B` / `#183427` | Copy check, save success, strong password |
| `Warning` | `#9A5808` / `#FFF6E5` | `#F2BC5A` / `#382D1B` | Expiring TOTP (<=5s), unsaved state, backup age |
| `Danger` | `#B4342E` / `#FDEEEC` | `#F3968E` / `#3E252A` | Destructive actions, plaintext warnings, errors |

### Typography, spacing, and density

- **Type scale**: `OTPDisplay` 36 DIP Bold, `PageTitle` 24 DIP Bold, `SectionTitle` 16 DIP Bold, `Body` 14 DIP Regular/Bold, `Caption` 12 DIP, `Micro` 11 DIP.
- **Spacing**: `4 / 8 / 12 / 16 / 20 / 24 / 32` DIP. **Radii**: `6` (rows), `8` (inputs/buttons), `10` (`FieldGroup` / TOTP / metric cards), `12` (modals/popovers/toasts), `999` (badges).
- **Density**: Desktop controls use 36–38 DIP inputs/buttons, 32 DIP icon buttons, 32 DIP nav rows, 58 DIP list rows. Future touch targets scale to 44–48 DIP using the same component tree.

## Responsive breakpoints

| Breakpoint | Width | Layout |
|---|---|---|
| **Wide desktop** | `>= 1120 DIP` | Three-pane resizable `Split` (sidebar 200, list 304, detail flex with 760 DIP max reading width) |
| **Compact desktop** | `760 - 1119 DIP` | Compact three-pane (sidebar 180, list 264, detail flex) |
| **Narrow / tablet** | `560 - 759 DIP` | Stack between list and detail with back navigation; sidebar opens as drawer |
| **Mobile (planned)** | `< 560 DIP` | Single-column stack + bottom 4-tab bar; popovers map to bottom sheets |

## Information architecture

- **Top bar (52 DIP)**: Brand title, vault switcher `PopoverMenuButton` (vault summary, recent vaults, open/create, screen capture), password generator trigger, theme toggle, and Lock button. Synthetic builds show a compact badge instead of a permanent footer bar.
- **Left sidebar**:
  - Views: All Items, Favorites, Recent.
  - Types: Password, TOTP (dedicated `timer` icon), Text, Card, Phone.
  - Organization: Collapsible Tags filter with counts, Archive, Trash.
  - Bottom centers (three non-overlapping destinations): **Security Center** (health audit), **Data & Transfer** (3 tabs: Backup & Restore, Import, Export), and **Settings** (3 tabs: General & Appearance, Security & Auto-Lock, Master Password & Recovery).

## Workspace and task views

- **Middle list**: Native `SearchField`, `+ New` `PopoverMenuButton` (5 entry kinds), sort selector, 58 DIP two-line rows with icon badge, subtitle (including card last-4 digits), favorite star, hover quick-copy, and right-click `ContextMenuBase`.
- **Reading detail**: Sticky header (kind badge, favorite, Edit, `...` `PopoverMenuButton` for Archive/Trash/Restore/Delete), `FieldGroup` credential card with wrapping `Selectable()` values, `CopyButton` inline checkmark feedback, 15s secret auto-hide, TOTP card with ring countdown and non-expiring footer hint, tag badges (click to filter), collapsible URL match tester, compact attachment list with in-app image preview, and collapsible history timeline.
- **Editing detail**: Sticky header (status dot, Cancel, Save), password `Meter` + inline generator `Popover`, `TokenField` for tags, compact row editors for custom fields, URL rules, and links.
- **Modals and centers**: Unsaved changes, destructive confirmations, and draft recovery render inside `DialogBase` / `Modal` over the workspace. Welcome/unlock/create renders inside a centered 460 DIP card with recent-vault quick unlock.

## Feedback and keyboard shortcuts

- Replace string-matched error checks with typed status levels (`info`, `success`, `warn`, `error`) and non-blocking `ToastViewportBase` overlays. Toasts never contain plaintext secrets.
- Shortcuts (`Cmd` on macOS, `Ctrl` on Windows/Linux): `Cmd/Ctrl+F` search, `Cmd/Ctrl+N` new menu, `Cmd/Ctrl+E` edit, `Cmd/Ctrl+S` save, `Cmd/Ctrl+L` lock, `Esc` dismiss popover/modal/edit/search, `Up/Down` navigate list, `Enter` unlock or open.
