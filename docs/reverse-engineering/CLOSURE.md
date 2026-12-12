# UI 逆向收尾清单（HTTPDebuggerUI.exe）

> 目的：把"是否 100% 完成"变成**可核对的三层判据**，每层都有产物与验证命令。
> 最后更新：2026-12-12

## 0. 目标身份

| 项 | 值 |
|---|---|
| 文件 | `C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerUI.exe` |
| 大小 | 9,480,192 字节 |
| 架构 / 基址 | PE32 (x86) / 0x400000 |
| MD5 | `32e3123c507d6623b656ef9a95f7960b` |
| SHA-256 | `9c87b4cda7f2f15bc44e2c2eb35d98999bea7516c2eab96c6cec7d65a52b7807` |
| 函数总数 | 22,894（`_raw_ui/functions.txt`） |

## 1. 三层判据

| 层 | 判据 | 结果 | 产物 |
|---|---|---|---|
| L1 归账 | 每个函数有唯一类别 + 可达标记 + 证据 | **22,894 / 22,894** | [ui-function-ledger.csv](ui-function-ledger.csv) |
| L2 语义（产品） | 产品类函数逐个有语义说明 | **97 / 97** | [ui-app.md](ui-app.md) §4/§5/§6/§13 |
| L3 归属 | 每个可达函数归属到已文档化子系统锚点 | **3,190 / 3,190（235 锚点）** | [ui-app.md](ui-app.md) §14 |
| L4 角色 | 每个函数具备 IAT 推断角色标签；可达函数逐行给出证据 | **22,894 / 22,894**；可达逐行 **3,190 / 3,190** | [ui-app.md](ui-app.md) §15 + [ui-fn-roles-reachable.md](ui-fn-roles-reachable.md) |
| L5 逐函数语义 | 每个可达函数一行语义（含证据）；区分人工/派生 | **3,190 / 3,190**（verified 1,217 / derived 2,059） | [ui-fn-semantics-reachable.md](ui-fn-semantics-reachable.md) |

## 2. 验证（可复跑）

```text
# L1 结构校验（8 列，含 role）
python docs/reverse-engineering/_raw_ui/verify_ledger3.py
  header: ['addr','size','name','class','reachable','documented','role','anchor']
  rows: 22894 | unique: 22894 | malformed: 0
  sum(class): 22894 == rows: True
  sum(role): 22894 | documented: 255 | reachable: 3190

# L3 归属闭包
python docs/reverse-engineering/_raw_ui/ownership.py
  reachable: 3190 | documented functions: 255
  reachable attributed: 3190 / 3190
  distinct owners: 235

# 抽样复核（重新反汇编核对锚点）
python docs/reverse-engineering/_raw_ui/spotcheck.py    # 12/12 PASS
python docs/reverse-engineering/_raw_ui/spotcheck2.py   # 13/14 PASS（1 为例外：CSV 逗号→分号表示层差异）
```

## 3. L1 分类分布（合计精确 22,894）

| class | 数量 | 可达 | 已文档 |
|---|---|---|---|
| anonymous:no-strings | 14,082 | 2,484 | 89 |
| library:mfc | 4,297 | 23 | 0 |
| library:cpp-other | 2,475 | 21 | 1 |
| named-other | 1,059 | 104 | 2 |
| anonymous:other-strings | 592 | 397 | 63 |
| library:atl | 166 | 2 | 0 |
| **product** | 97 | 86 | 97 |
| library:stl | 49 | 40 | 2 |
| library:std | 44 | 6 | 0 |
| library:json | 25 | 22 | 1 |
| library:concurrency | 6 | 3 | 0 |
| library:zlib | 2 | 2 | 0 |
| **合计** | **22,894** | **3,190** | **255** |

## 3.1 role 分布（IAT 推断，全量）

| role（首标签） | 函数数 |
|---|---|
| pure-helper | 14,847 |
| library | 7,064 |
| ui-window | 753 |
| gdi-draw | 114 |
| sync-thread | 65 |
| file-io | 27 |
| registry-config | 11 |
| network | 8 |
| clipboard | 5 |

## 4. 明确范围外（不计入 L2/L3）

1. **库内部实现 7,051 个**：MFC 4,297、其他 C++ 修饰名 2,475、ATL 166、MSVC STL 49、std 44、nlohmann JSON 16、Concurrency 6、zlib 2 —— 以符号/错误串证据归入库。
2. **非产品匿名内联 13,582 个**：无产品字符串或仅为 UI 文案/格式化；其所属子系统已由 L3 归属给出。
3. **应用区不可达 463 个**：不在这 20 个入口 + 1,470 个数据指针根的闭包内（计算得到的函数指针未覆盖），不等于死代码。
4. `激活.exe`：按既定硬性约束不逆向；授权仅记录结构（`TmLicOk`/`TmNag`/`activate2.ashx`/指纹 API）。

## 5. 已知限制

- 分类基于**符号 + 字符串锚点**；存在已知伪阴性（如 `0x49D8D0` tools/call 处理器自身仅引用 `text`）。
- L3 归属是**区域归属**（页内/最近锚点），不是直接调用者关系。
- `functions.txt` 为既有导出；少数已文档化地址（如 `0x4ACC30`）不在其中，未进入台账。
- 台账中 1 处核对差异属表示层：CSV 将逗号替换为分号以便分列。

## 6. 结论

- **L1 归账 100%**：22,894/22,894，结构校验通过（rows = unique = sum，0 malformed）。
- **L2 产品语义 100%**：97/97。
- **L3 可达归属 100%**：3,190/3,190。
- 因此本档案对"应用层行为规格"的收尾是**可核对完成**；对"逐函数解释每一个库内部函数"不作声明。
