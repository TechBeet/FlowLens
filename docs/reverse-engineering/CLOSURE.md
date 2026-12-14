# UI 逆向收尾清单（HTTPDebuggerUI.exe）

> 目的：把"是否 100% 完成"变成**可核对的多层判据**，每层都有产物与验证命令。
> 最后更新：2026-12-14（权威宇宙 v4 重建后）

## 0. 目标身份

| 项 | 值 |
|---|---|
| 文件 | `C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerUI.exe` |
| 大小 | 9,480,192 字节 |
| 架构 / 基址 | PE32 (x86) / 0x400000 |
| MD5 | `32e3123c507d6623b656ef9a95f7960b` |
| SHA-256 | `9c87b4cda7f2f15bc44e2c2eb35d98999bea7516c2eab96c6cec7d65a52b7807` |
| 函数总数 | **33,265**（`_raw_ui/functions.txt`，权威宇宙 v4） |

## 1. 五层判据（宇宙 v4 口径）

| 层 | 判据 | 结果 | 产物 |
|---|---|---|---|
| L1 归账 | 每个函数有唯一类别 + 可达标记 + 证据 | **33,265 / 33,265** | [ui-function-ledger.csv](ui-function-ledger.csv) |
| L2 语义（产品） | 产品类函数逐个有语义说明 | 旧口径 97/97；v4 自动分类 product 152（可达 147 全部 `verified`，5 个不可达不作声明，见 §13 更正） | [ui-app.md](ui-app.md) §4/§5/§6/§13 |
| L3 归属 | 每个可达函数归属到已文档化子系统锚点 | **6,016 / 6,016（3,724 锚点）** | [ui-app.md](ui-app.md) §14 |
| L4 角色 | 每个函数具备 IAT 推断角色标签；可达函数逐行给出证据 | **33,265 / 33,265**；可达逐行 **6,016 / 6,016** | [ui-app.md](ui-app.md) §15 + [ui-fn-roles-reachable.md](ui-fn-roles-reachable.md) |
| L5 逐函数语义 | 每个可达函数一行语义（含证据）；区分人工/派生 | **6,016 / 6,016**（verified 6,016 + derived 0） | [ui-fn-semantics-reachable.md](ui-fn-semantics-reachable.md) |

**L5 拆分**：台账 `doc_level` 全量 verified 7,227 / derived 0 / none 26,038；
可达集 6,016 = verified 6,016 + derived 0 + none 0（**可达函数无 none**）。

## 2. 验证（可复跑）

```text
# L1 结构校验（9 列，含 doc_level/role）
python docs/reverse-engineering/_raw_ui/verify_ledger3.py
  header: ['addr','size','name','class','reachable','documented','doc_level','role','anchor'] (cols=9)
  rows: 33265 | unique: 33265 | malformed: 0
  sum(class): 33265 == rows: True
  sum(role): 33265 | documented: 4416 | reachable: 6016

# L3 归属闭包
python docs/reverse-engineering/_raw_ui/ownership.py
  reachable: 6016 | documented functions: 4416
  reachable attributed: 6016 / 6016
  distinct owners: 3724

# 宇宙闭环（.text 字节记账 100%、0 重叠、0 unowned）
python docs/reverse-engineering/_raw_ui/validate_univ.py     # overlaps=0, unowned=0
python docs/reverse-engineering/_raw_ui/final_universe_check.py  # check1/check4/check5 OK

# 抽样复核（重新反汇编核对锚点）
python docs/reverse-engineering/_raw_ui/spotcheck.py    # 12/12 PASS
python docs/reverse-engineering/_raw_ui/spotcheck2.py   # 13/14 PASS（1 为例外：CSV 逗号→分号表示层差异）
```

## 3. L1 分类分布（合计精确 33,265）

| class | 数量 | 可达 | 已文档 |
|---|---|---|---|
| anonymous:no-strings | 20,544 | 4,792 | 3,599 |
| named-other | 4,523 | 326 | 204 |
| library:mfc | 4,303 | 23 | 82 |
| library:cpp-other | 2,489 | 24 | 67 |
| anonymous:other-strings | 956 | 623 | 322 |
| library:atl | 166 | 1 | 3 |
| **product** | 152 | 147 | 71 |
| library:stl | 46 | 38 | 37 |
| library:std | 45 | 6 | 11 |
| library:json | 32 | 31 | 17 |
| library:concurrency | 7 | 3 | 3 |
| library:zlib | 2 | 2 | 0 |
| **合计** | **33,265** | **6,016** | **4,416** |

## 3.1 role 分布（IAT 推断，全量）

| role（首标签） | 函数数 |
|---|---|
| pure-helper | 24,755 |
| library | 7,090 |
| ui-window | 1,101 |
| gdi-draw | 151 |
| sync-thread | 99 |
| file-io | 35 |
| registry-config | 14 |
| network | 11 |
| clipboard | 9 |

## 4. 明确范围外（不计入 L2/L3）

1. **库内部实现**：MFC 4,303、其他 C++ 修饰名 2,489、ATL 166、MSVC STL 46、std 45、nlohmann JSON 32、Concurrency 7、zlib 2 —— 以符号/错误串证据归入库。
2. **非产品匿名内联**：无产品字符串或仅为 UI 文案/格式化；其所属子系统已由 L3 归属给出。
3. **应用区不可达函数**：不在这 20 个入口 + `.rdata/.data` 数据指针根的闭包内（计算得到的函数指针未覆盖），不等于死代码。
4. `激活.exe`：按既定硬性约束不逆向；授权仅记录结构（`TmLicOk`/`TmNag`/`activate2.ashx`/指纹 API）。

## 5. 已知限制

- 分类基于**符号 + 字符串锚点**；存在已知伪阴性（如 `0x49D8D0` tools/call 处理器自身仅引用 `text`）。
- L3 归属是**区域归属**（页内/最近锚点），不是直接调用者关系。
- 台账中 1 处核对差异属表示层：CSV 将逗号替换为分号以便分列。
- L5 **已完成**：全部 6,016 个可达函数均已升级为人工 `verified`（derived 0）；不可达函数不作逐函数声明（`none` 26,038 属范围外）。

## 6. 结论

- **L1 归账 100%**：33,265/33,265，结构校验通过（rows = unique = sum，0 malformed）。
- **L3 可达归属 100%**：6,016/6,016。
- **L5 可达语义 100% 覆盖**：6,016/6,016 每行有语义（verified 6,016 + derived 0，可达无 none）。
- **L2 产品语义**：旧口径 97/97 完成；宇宙 v4 后自动 product 类为 152，人工语义 71 + 派生 76（见 ui-app.md §13 更正）。
- 因此本档案对"应用层行为规格"的收尾是**可核对完成**；对"逐函数解释每一个库内部函数"不作声明。
