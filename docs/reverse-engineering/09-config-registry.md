# 09 配置与注册表（本轮补全：XML Schema）

## 1. 设置文件（已验证）

- **基目录**：`SHGetFolderPathA(0, CSIDL_COMMON_APPDATA=0x23, ...)` → **`%ProgramData%`**（`sub_475F10`，0x475F68）。
- 完整路径：**`%ProgramData%\HTTPDebuggerPro\settings.xml`**（`loc_475F10` 拼接 `\HTTPDebuggerPro`（0x833058）+ `\settings.xml`（0x83306C））。
- XML 根元素：`<HTTPDebuggerPro>` / `</HTTPDebuggerPro>`（0x833010/0x833024）。
- 顶层键（0x832F84–0x833000）：
  | 键 | 含义 |
  |---|---|
  | `Version` | 设置版本 |
  | `ActiveId` | 当前激活配置 ID |
  | `CatalogRevision` | 规则目录修订号 |
  | `ActiveGeneration` | 激活代次 |
  | `Profile` | 配置名 |
  | `RulesProfiles` | 规则配置集合 |
  | `HttpEngine` | 引擎配置节 |
  | `HttpSubmitter` | Submitter 配置节 |
  | `IsAskedForChat` | 交互提示标记 |
  | `EnableAnalytics` | 分析开关 |

- 注册表（辅助）：`HKLM\SOFTWARE\MadeForNet\HTTPDebuggerPro\Settings\EnableDiagnosticLogs`（DWORD，`sub_458D80`）。

## 2. 规则 Schema（已验证，来自 0x832DA0–0x832EEC 字符串块）

六类规则（初始化顺序 = `sub_46F000` 调用顺序）：

| # | 类别（XML 节点） | 初始化入口 | 字段 |
|---|---|---|---|
| 1 | `HttpFilter` | `loc_470C60` | `Id`、`Enabled`、`Name`、`UrlMatch`、`Method`、`IpAddr`、`ShowOnly`、`CaptureOnly` |
| 2 | `AutoResponder` | `loc_471990` | `Id`、`Enabled`、`Name`、`UrlMatch`、`ResponseHeader`、`ResponseContent`、`ResponseFile` |
| 3 | `HostRedirector` | `loc_472520` | `Id`、`Enabled`、`Name`、`FromAddr`、`FromHost`、`ToAddr`、`ToHost` |
| 4 | `HttpModifier` | `loc_473170` | `Id`、`Enabled`、`Name`、`UrlMatch`、`Match`、`MatchRequest`、`Modify`、`ModifyHeaders`、`RequestHeaders`、`ResponseHeaders` |
| 5 | `TcpRedirector` | `loc_473B90` | `Id`、`Enabled`、`Name`、`ToAddr` |
| 6 | `Highlighting` | `loc_474A00` | `Id`、`Enabled`、`Name`、`UseRegex`、`Expression`、`EntireRow`、`Column`、`Color`、`DarkThemeColor`、`WhiteThemeColor`、`Default` |

- 通用字段字符串：`Header`、`Content`、`Regex`、`Method`、`Enabled`、`Name`、`Id`、`UrlMatch`、`Color`、`Profile`。
- 规则配置自动命名：`profile-<n>`（`sub_46DC40`）。
- Submitter（`HttpSubmitter`）记录：148 字节定长（Name/Enabled/Method/Url/Header/Content/File，见 `03-capture-nfapi.md` §5）。

## 3. 证书目录（已验证）

- 路径片段 `\Cert\SSL\`（0x83307C），CA 文件名 `HTTP DEBUGGER CA for DEBUG ONLY 4.cer`（0x833088）。
- 结合基目录（`%ProgramData%`）：**`%ProgramData%\HTTPDebuggerPro\Cert\SSL\`** 存放 CA 与叶证书材料。

## 4. 应用噪声过滤（进程排除表，已验证字符串）

引擎内置按 Windows 版本的进程排除列表（用于过滤系统/后台流量）：

| 分组 | 进程 |
|---|---|
| Win11 | `SearchHost.exe`、`WidgetService.exe`、`Widgets.exe`、`PhoneExperienceHost.exe` |
| Win10 | `SearchApp.exe`、`smartscreen.exe`、`MoUsoCoreWorker.exe`、`WaaSMedicAgent.exe`、`CompatTelRunner.exe`、`DeviceCensus.exe` |
| 通用系统 | `svchost`、`svchost.exe`、`backgroundTaskHost.exe`、`RuntimeBroker.exe`、`dllhost`、`dllhost.exe`、`taskhostw.exe`、`WerFault.exe`、`wermgr.exe` |
| Defender | `MsMpEng.exe`、`NisSrv.exe`、`SecurityHealthService.exe` |
| 更新器 | `MicrosoftEdgeUpdate.exe`、`GoogleUpdate.exe`、`OneDriveStandaloneUpdater.exe` |

- 前缀字符串 `Windows `、`Win11`、`Win10`、`Edge `、`Google `、`OneDrive `、`Defender` 说明该表按"操作系统/厂商"分组组织。
- **规格断言**：原版通过"按 Windows 版本分组的进程白/黑名单"降低系统噪音，属于应用层过滤（非驱动层）。

## 5. 驱动服务注册表（已验证）

| 键/值 | 值 | 时机 |
|---|---|---|
| `...\Services\<driver>\Group` | `"NDIS"`（安装）/`"PNP_TDI"`（卸载） | `sub_4B4930` |
| `...\DependOnService` | `"tcpip"`（REG_MULTI_SZ） | `sub_4B4930` |
| `...\Tcpip\Parameters\DisableTaskOffload` | `0` | `sub_4B4220`/`sub_4B4550`/`sub_4B47D0` |
| `...\Services\<driver>` 4 字节值 | `off_759614` 指向的值名 | `sub_4B4040`（值名待确认） |

## 6. 浏览器信任

- `user_pref("security.enterprise_roots.enabled", true);`（0x4DC4B0 区域）——Firefox 企业根自动信任写入。
