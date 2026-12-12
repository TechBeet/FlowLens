# 02 服务生命周期、驱动部署与注册表

> 本轮新增：入口链、wmain、`/install` `/remove` `/run`、ServiceMain、控制处理函数、状态机与超时。

## 1. 入口链（已验证）

```
PE start (0x72124F)
  → __scrt_common_main_seh (0x721xxx)
    → wmain (0x484620)                  [xref 0x7211C6]
```

`wmain` 通过 CRT 全局 `__argc`（`sub_73240E` 返回 `&dword_859314`，即 `__argc` 地址）分派：

| 条件 | 路径 |
|---|---|
| `argc == 1` | **服务模式**：初始化 IPC（`sub_452470` 写端、`sub_452B20` 读端）→ 构造 SERVICE_TABLE_ENTRY → `StartServiceCtrlDispatcherA` |
| `argc == 2` | **控制台模式**：解析命令行（`/install`、`/remove`、`/run`） |
| 其他 | 直接退出 |

SERVICE_TABLE_ENTRY（栈上构造，0x484675）：

| 字段 | 值 |
|---|---|
| `lpServiceName` | `"HTTPDebuggerPro"`（0x832F64） |
| `lpServiceProc` | **0x4844B0（ServiceMain）** |
| 终止项 | 0, 0 |

> 注：0x4844B0 在 IDA 中被误判为数据（`dd`），已用 capstone 直接反汇编文件字节恢复（见 `_raw/svcmain_capstone.asm`）。

## 2. 控制台模式（wmain 0x484620）

### 2.1 `/install`

1. `GetModuleFileNameA` 取自身路径；
2. `OpenSCManagerA(0,0,0xF003F)`；
3. `CreateServiceA("HTTPDebuggerPro", "HTTPDebuggerPro", 0xF01FF, 0x10, 2, 1, <path>, 0,0,0,0,0)`：
   - `dwDesiredAccess = 0xF01FF`（SERVICE_ALL_ACCESS），
   - `dwServiceType = 0x10`（SERVICE_WIN32_OWN_PROCESS），
   - `dwStartType = 2`（AUTO_START），
   - `dwErrorControl = 1`（NORMAL）；
4. `ChangeServiceConfig2A(SERVICE_CONFIG_DESCRIPTION=1, "HTTPDebuggerPro Windows Service")`（0x832F9C 附近字符串）；
5. `StartServiceA`；
6. 驱动清理（`loc_4594F0` 判断驱动路径是否就绪；未就绪记录
   `"Driver cleanup skipped: the current dri..."`；就绪则 `sub_482FB0` + `loc_482AF0`）。

### 2.2 `/remove`

1. `OpenSCManagerA` → `OpenServiceA("HTTPDebuggerPro", 0xF01FF)`；
2. `ControlService(SERVICE_CONTROL_STOP=1)`；
3. 失败且 `GetLastError() == 0x426`（1062, ERROR_SERVICE_NOT_ACTIVE）时继续；
4. `DeleteService`；随后同样执行驱动清理。

### 2.3 `/run`

1. 初始化 IPC 写/读端（同服务模式）；
2. 置全局运行标志（`dword_854AFC=1`）；
3. 调用引擎启动 `loc_48B560`（见 `03-capture-nfapi.md` §2.1）。

## 3. ServiceMain（0x4844B0，capstone 恢复）

| 步骤 | 行为 |
|---|---|
| 1 | `ServiceStatus.dwServiceType = 0x30`（SERVICE_WIN32，即 OWN_PROCESS|SHARE_PROCESS 位） |
| 2 | `RegisterServiceCtrlHandlerA("HTTPDebuggerPro", 0x4843D0)`，结果存 `hServiceStatus`（0x859A34） |
| 3 | `SetServiceStatus(START_PENDING=2, dwWaitHint=0x2BF20=180000ms)`（启动等待 3 分钟） |
| 4 | 调用引擎启动 `0x48B560` |
| 5a | 失败：`dwCurrentState=STOPPED(1)`，`dwWin32ExitCode=0x42A`（1066, ERROR_SERVICE_SPECIFIC_ERROR），`dwServiceSpecificExitCode=1` |
| 5b | 成功：`dwControlsAccepted=SERVICE_ACCEPT_STOP(1)`，`dwCurrentState=RUNNING(4)`；置引擎运行标志（0x859A30=1） |
| 6 | 主循环：`Sleep(1500)` 直到运行标志（0x854AFC）清零 |

## 4. 控制处理函数（0x4843D0，已反编译）

- 仅处理 `SERVICE_CONTROL_STOP == 1`：
  1. `dwControlsAccepted=0`，`dwCurrentState=SERVICE_STOP_PENDING(3)`，`dwWaitHint=30000ms`，checkpoint 递增，`SetServiceStatus`；
  2. 若引擎存活（`dword_859A30`）：调用引擎停止 `loc_48C160`，清除标志；
  3. `dwCurrentState=SERVICE_STOPPED(1)`，`SetServiceStatus`。
- 其他控制码：无操作（保持原状态）。

**状态机**：START_PENDING(2, 180s) → RUNNING(4, ACCEPT_STOP) → STOP_PENDING(3, 30s) → STOPPED(1)；失败路径 STOPPED + 1066/1。

## 5. 服务与驱动身份

| 对象 | 值 | 证据 |
|---|---|---|
| 产品服务名 | `HTTPDebuggerPro` | 0x832F64；wmain/ServiceMain |
| 服务描述 | `HTTPDebuggerPro Windows Service` | `/install` 路径 |
| 驱动服务名 | `HttpDebuggerSdk%u%u%u%u`（动态） | `sub_459330`；`sub_459230` 校验 |
| 驱动文件 | `netfilter2.sys`（win32/x64） | 0x83092C/0x830944 |

## 6. 驱动部署（已验证）

`sub_497A70`：

1. 解析打包驱动路径（`loc_459460`）；
2. 目标 `%SystemDirectory%\drivers\<name>.sys`；
3. WOW64 重定向保护（`Wow64DisableWow64FsRedirection`）；
4. `CopyFileA` + `sub_497D00` 校验（失败串含 `copyError`、`source`、`target`）；
5. `sub_4B4550` → `nf_registerDriver`（失败串 `"nf_registerDriver returned %d for %s"`）。

配套：

- `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\DisableTaskOffload = 0`（`sub_4B4220`/`sub_4B4550`/`sub_4B47D0`）；
- 服务键 `Group = "NDIS"`、`DependOnService = "tcpip"`（安装）/`Group = "PNP_TDI"`（卸载）（`sub_4B4930`）；
- 卸载：`sub_4B47D0`（`OpenServiceA` → `DeleteService`）。

## 7. 驱动清理（已验证）

- `sub_483000`：枚举 `HKLM\SYSTEM\CurrentControlSet\Services` 子键，按 `sub_4591D0` 匹配后 `loc_4838D0` 删除；
- `sub_4836F0`：删除 `%SystemRoot%\System32\drivers\<name>.sys`；占用时 `MoveFileExA(..., MOVEFILE_DELAY_UNTIL_REBOOT=4)`；
- 错误串：`Driver cleanup: cannot open...`、`...deleted %s.`、`...scheduled for delete on reboot.`、`...could not be scheduled...`。

## 8. 设置与诊断

- `HKLM\SOFTWARE\MadeForNet\HTTPDebuggerPro\Settings` → `EnableDiagnosticLogs`（DWORD）；
- 另有 XML 设置文件 `...\HTTPDebuggerPro\settings.xml`（见 `09-config-registry.md`）。

## 9. 会话/进程信息

- `sub_4D9D80` 动态加载 `Wtsapi32.dll`（`WTSQuerySessionInformationA/W`、`WTSFreeMemory`）；
- `ProcessIdToSessionId` 于 `sub_4D9ED0`/`sub_4DA030`；
- `SESSIONID: ` 字符串用于日志/字段拼接。
