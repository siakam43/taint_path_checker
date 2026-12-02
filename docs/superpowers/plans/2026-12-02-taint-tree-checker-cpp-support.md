# taint-tree-checker C/C++ 双语言支持实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 taint-tree-checker 以原生双语形态同时支持 C 与 C++ 调用树分析；输入/输出契约与判定逻辑不变，新增两个 C++ 夹具验证，并以既有 C 夹具回归确认零回归。

**Architecture:** 纯提示词改造：就地扩展 `taint-tree-checker/SKILL.md`（术语、输入解析、源码定位、污点传播、间接调用解析、危险使用/校验、报告与自检），不做结构重组；新增 `test_fixtures/cpp_tree_test/`（解析兼容 + C++ 判定）与 `test_fixtures/cpp_virtual_repair/`（虚分发兜底 + 修复树）两个夹具。TDD 顺序：建夹具 → 旧技能基线（RED）→ 改 SKILL.md → 新技能重跑（GREEN）→ C 夹具回归。

**Tech Stack:** Markdown 提示词文件；验证方式为在 Claude Code 会话中按 SKILL.md 语义执行完整分析并核对报告；bash/python3 校验 JSON 与行号；git 提交。

**Spec:** `docs/superpowers/specs/2026-12-02-taint-tree-checker-cpp-support-design.md`

**工作目录:** `/home/admin/cc/wksp/siakam_security_skills/taint_path_checker`（dev 分支；本计划全部相对路径均以此为根，不 push）

---

## 执行约定

- **分析执行方式**：执行者即分析者——按 `taint-tree-checker/SKILL.md` 当前语义对夹具执行完整分析（等价于命令 `/taint-tree-checker <仓库根绝对路径> <tree_file>`）。`.claude/skills/taint-tree-checker/SKILL.md` 是指向 `taint-tree-checker/SKILL.md` 的符号链接，修改主文件即生效。
- **运行参数**：project_dir = 仓库根；tree_file = `test_fixtures/<夹具>/<TreeID>.json`；夹具树的 `file` 字段为仓库根相对路径（如 `test_fixtures/cpp_tree_test/test.cpp`）。
- **输出落点**：报告与修复树写入仓库根 `.ethunter_out/taint-tree-checker/`；核对通过后复制到 `test_fixtures/<夹具>/.ethunter_out/taint-tree-checker/` 并用 `git add -f` 入库（`.gitignore` 忽略 `.ethunter_out/`）。
- **预查重**：每次运行前必须删除仓库根 `.ethunter_out/taint-tree-checker/{TreeID}_result.md`，否则技能会跳过。
- **报告比对**：忽略"分析时间"行；漏洞判定、漏洞 ID 集合、修复树链集合不得变化。
- **提交**：每任务末提交到 dev 分支，不 push。

## Global Constraints

- SKILL.md 正文**严禁**出现 `taint_path_walker` / `taint-path-walker` 或任何上游工具名。
- SKILL.md **严禁**出现"新增 C++/C++ 适配/扩展 C++ 支持/升级"等历史性表述；须呈现为原生 C/C++ 双语 skill：现有 C 文案原样保留，C++ 规则融入同一结构。
- 输入契约不变：顶层键 `{入口函数名}${TreeID}`、链数组非空、链元素 `func`/`file`/`begin_line`；附加字段（`calls`/`taint_args`/`taint_via`）一律忽略；`func` 原样使用（支持限定名/运算符名/lambda 名）；`file` 为 rel。
- 输出契约不变：`.ethunter_out/taint-tree-checker/`、`{TreeID}_result.md`、`{TreeID}_tree_fixed.json`、报告结构、漏洞 ID 规则（`sha256("{rel}:{func}:{关键行号首行}")[:8]`）、深度 10/扇出 20。
- 不新增漏洞类别；不修改 `taint-path-checker/`、`taint-path-cleaner/`。
- C 回归夹具的判定与漏洞 ID 不得变化。

## Review Focus

1. **带附加字段与限定名的 C++ 树**：`calls`/`taint_via` 必须被忽略且不影响解析；入口一致性按 `func` 原文字符串比对；函数名含 `::` 不得误判"源码未找到"。→ Task 1 + Task 9
2. **类外成员函数定义定位**：`Sensor::process` 定义在类外时必须正确定位并继续分析，不得把类声明当函数体或误报源码缺失。→ Task 1 + Task 9
3. **虚分发逐 override 独立判定**：基类指针调用时枚举全部 override；一个校验完备不报、一个无校验必须报；短链必须修复补全。→ Task 2 + Task 10
4. **容器访问校验区分**：`v[idx]` 无校验须报，`v.at(idx)` 须判定安全不报。→ Task 1 + Task 9
5. **接收对象污点传播**：`tainted_obj.method()` 实参无污点时，方法内经 `this` 读取污点成员仍须继续追踪到危险使用点。→ Task 1 + Task 9

---

### Task 1: 创建 cpp_tree_test 夹具（test.cpp 与 cpp01.json）

**Files:**
- Create: `test_fixtures/cpp_tree_test/test.cpp`
- Create: `test_fixtures/cpp_tree_test/cpp01.json`

- [ ] **Step 1: 创建目录**

Run: `mkdir -p test_fixtures/cpp_tree_test`

- [ ] **Step 2: 写入 test.cpp（逐字节与下行一致；行号与 JSON/ID 强相关）**

文件 `test_fixtures/cpp_tree_test/test.cpp`：

```cpp
#include <cstdint>
#include <vector>

#define BUF_SIZE 64

static uint8_t g_buf[BUF_SIZE];

class BusBase {
public:
    virtual void transfer(const uint8_t *data, uint32_t len);
    virtual ~BusBase() {}
};

class SpiBus : public BusBase {
public:
    void transfer(const uint8_t *data, uint32_t len) override;
};

class UartBus : public BusBase {
public:
    void transfer(const uint8_t *data, uint32_t len) override;
};

void BusBase::transfer(const uint8_t *data, uint32_t len) {
    if (len > BUF_SIZE) return;
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];
}

void SpiBus::transfer(const uint8_t *data, uint32_t len) {
    if (len > BUF_SIZE) return;
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];
}

void UartBus::transfer(const uint8_t *data, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];  /* 无校验 → 漏洞1 */
}

class Sensor {
public:
    void process(uint32_t idx);
    void run();
    uint32_t m_idx;
};

void Sensor::process(uint32_t idx) {
    g_buf[idx] = 0xEE;  /* 无校验 → 漏洞2 */
}

void Sensor::run() {
    g_buf[m_idx] = 0xAA;  /* 接收对象污点 → 漏洞3 */
}

static void bump_ref(uint32_t &v) {
    g_buf[v] = 0xBB;  /* 引用传参 → 漏洞4 */
}

void cpp_entry(uint32_t sel, uint32_t idx, uint32_t len) {
    static std::vector<uint8_t> vec(BUF_SIZE);
    switch (sel) {
    case 0: { SpiBus b; b.transfer(g_buf, len); break; }   /* 校验完备 → 不报 */
    case 1: { UartBus b; b.transfer(g_buf, len); break; }  /* 进入漏洞1 */
    case 2: { Sensor s; s.process(idx); break; }           /* 进入漏洞2 */
    case 3: { Sensor s; s.m_idx = idx; s.run(); break; }   /* 进入漏洞3 */
    case 4: { bump_ref(idx); break; }                      /* 进入漏洞4 */
    case 5: { vec.at(idx) = 0xDD; break; }                 /* .at() 已校验 → 不报 */
    case 6: { vec[idx] = 0xCC; break; }                    /* 容器下标 → 漏洞5 */
    default: break;
    }
}
```

- [ ] **Step 3: 核对行号**

Run: `sed -n '29p;34p;35p;45p;46p;49p;50p;53p;54p;57p;60p;61p;62p;63p;64p;65p;66p' test_fixtures/cpp_tree_test/test.cpp`

Expected（依序）：`void SpiBus::transfer(...)`(29)、`void UartBus::transfer(...)`(34)、无校验循环行(35)、`void Sensor::process(...)`(45)、`g_buf[idx] = 0xEE;`(46)、`void Sensor::run()`(49)、`g_buf[m_idx] = 0xAA;`(50)、`static void bump_ref(...)`(53)、`g_buf[v] = 0xBB;`(54)、`void cpp_entry(...)`(57)、case 0(60)、case 1(61)、case 2(62)、case 3(63)、case 4(64)、case 5(65)、case 6(66)。

- [ ] **Step 4: 写入 cpp01.json（模拟上游实际输出形态：限定名 + calls 附加字段）**

文件 `test_fixtures/cpp_tree_test/cpp01.json`：

```json
{
    "cpp_entry$cpp01": [
        [
            {"func": "cpp_entry", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "57",
             "calls": [{"callee": "SpiBus::transfer", "line": "60", "taint_args": ["len"]}]},
            {"func": "SpiBus::transfer", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "29"}
        ],
        [
            {"func": "cpp_entry", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "57",
             "calls": [{"callee": "UartBus::transfer", "line": "61", "taint_args": ["len"]}]},
            {"func": "UartBus::transfer", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "34"}
        ],
        [
            {"func": "cpp_entry", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "57",
             "calls": [{"callee": "Sensor::process", "line": "62", "taint_args": ["idx"]}]},
            {"func": "Sensor::process", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "45"}
        ],
        [
            {"func": "cpp_entry", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "57",
             "calls": [{"callee": "Sensor::run", "line": "63", "taint_args": [], "taint_via": "receiver member m_idx"}]},
            {"func": "Sensor::run", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "49"}
        ],
        [
            {"func": "cpp_entry", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "57",
             "calls": [{"callee": "bump_ref", "line": "64", "taint_args": ["v"]}]},
            {"func": "bump_ref", "file": "test_fixtures/cpp_tree_test/test.cpp", "begin_line": "53"}
        ]
    ]
}
```

- [ ] **Step 5: 验证 JSON 可解析且键/入口一致**

Run: `python3 -m json.tool test_fixtures/cpp_tree_test/cpp01.json > /dev/null && python3 - <<'EOF'
import json
d=json.load(open('test_fixtures/cpp_tree_test/cpp01.json'))
k=list(d)[0]
assert k=='cpp_entry$cpp01', k
assert all(c[0]['func']=='cpp_entry' for c in d[k])
assert len(d[k])==5
print('JSON_OK')
EOF`

Expected: `JSON_OK`

- [ ] **Step 6: 提交夹具文件**

```bash
git add test_fixtures/cpp_tree_test/test.cpp test_fixtures/cpp_tree_test/cpp01.json
git commit -m "test: add cpp_tree_test fixture for C++ tree analysis"
```

---

### Task 2: 创建 cpp_virtual_repair 夹具（test.cpp 与 cpp02.json）

**Files:**
- Create: `test_fixtures/cpp_virtual_repair/test.cpp`
- Create: `test_fixtures/cpp_virtual_repair/cpp02.json`

- [ ] **Step 1: 创建目录**

Run: `mkdir -p test_fixtures/cpp_virtual_repair`

- [ ] **Step 2: 写入 test.cpp（逐字节与下行一致）**

文件 `test_fixtures/cpp_virtual_repair/test.cpp`：

```cpp
#include <cstdint>

#define BUF_SIZE 64

static uint8_t g_buf[BUF_SIZE];

class BusBase {
public:
    virtual void transfer(const uint8_t *data, uint32_t len);
    virtual ~BusBase() {}
};

class SpiBus : public BusBase {
public:
    void transfer(const uint8_t *data, uint32_t len) override;
};

class UartBus : public BusBase {
public:
    void transfer(const uint8_t *data, uint32_t len) override;
};

void BusBase::transfer(const uint8_t *data, uint32_t len) {
    if (len > BUF_SIZE) return;
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];
}

void SpiBus::transfer(const uint8_t *data, uint32_t len) {
    if (len > BUF_SIZE) return;
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];
}

void UartBus::transfer(const uint8_t *data, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];  /* 无校验 → 漏洞 */
}

static BusBase *g_bus;

static void init_bus(uint32_t kind) {
    static SpiBus spi;
    static UartBus uart;
    g_bus = (kind == 0) ? static_cast<BusBase *>(&spi) : static_cast<BusBase *>(&uart);
}

void bus_driver(uint32_t len) {
    g_bus->transfer(g_buf, len);
}
```

- [ ] **Step 3: 核对行号**

Run: `sed -n '23p;28p;33p;34p;37p;39p;42p;45p;46p' test_fixtures/cpp_virtual_repair/test.cpp`

Expected（依序）：`void BusBase::transfer(...)`(23)、`void SpiBus::transfer(...)`(28)、`void UartBus::transfer(...)`(33)、无校验循环行(34)、`static BusBase *g_bus;`(37)、`static void init_bus(...)`(39)、`g_bus = (kind == 0) ? ...`(42)、`void bus_driver(uint32_t len)`(45)、`g_bus->transfer(g_buf, len);`(46)。

- [ ] **Step 4: 写入 cpp02.json（单链，仅入口节点——迫使技能自行解析虚分发并补链）**

文件 `test_fixtures/cpp_virtual_repair/cpp02.json`：

```json
{
    "bus_driver$cpp02": [
        [
            {"func": "bus_driver", "file": "test_fixtures/cpp_virtual_repair/test.cpp", "begin_line": "45"}
        ]
    ]
}
```

- [ ] **Step 5: 验证 JSON 可解析**

Run: `python3 -m json.tool test_fixtures/cpp_virtual_repair/cpp02.json > /dev/null && echo JSON_OK`

Expected: `JSON_OK`

- [ ] **Step 6: 提交夹具文件**

```bash
git add test_fixtures/cpp_virtual_repair/test.cpp test_fixtures/cpp_virtual_repair/cpp02.json
git commit -m "test: add cpp_virtual_repair fixture for virtual dispatch resolution"
```

---

### Task 3: 基线运行（RED：记录旧技能在 C++ 树上的缺漏）

**Files:**
- 产出（不入库）: `{仓库根}/.ethunter_out/taint-tree-checker/cpp01_result.md`、`cpp02_result.md`

- [ ] **Step 1: 按当前（未修改）SKILL.md 语义执行 cpp01 基线分析**

调用 taint-tree-checker（project_dir=仓库根，tree_file=`test_fixtures/cpp_tree_test/cpp01.json`），完整执行解析 → 读码 → 污点追踪 → 校验判定 → 报告。运行前确认仓库根 `.ethunter_out/taint-tree-checker/cpp01_result.md` 不存在。

- [ ] **Step 2: 保存 cpp01 基线报告**

Run: `cp .ethunter_out/taint-tree-checker/cpp01_result.md /tmp/cpp01_baseline_result.md`

- [ ] **Step 3: 按当前 SKILL.md 语义执行 cpp02 基线分析并保存**

调用 taint-tree-checker（tree_file=`test_fixtures/cpp_virtual_repair/cpp02.json`），随后：

Run: `cp .ethunter_out/taint-tree-checker/cpp02_result.md /tmp/cpp02_baseline_result.md`

- [ ] **Step 4: 记录基线证据**

Read 两份基线报告，逐项记录：
1. cpp01 结论漏洞数与出现的 TAINT ID（预期 ≤ 5，通常因 C++ 构造处理缺失而漏报）。
2. 是否出现"源码未找到"（误判 `Class::method` 定位失败）、"无法追踪"（虚调用被直接放弃）、把整个类当函数体等异常。
3. 是否区分 `vec.at(idx)`（不报）与 `vec[idx]`（应报）。
4. cpp02 是否解析 `g_bus->transfer` 的虚分发目标（预期为 0 漏洞或漏报 UartBus::transfer）。

判定分支：若某个夹具基线已完全符合 GREEN 预期（cpp01 五个 ID 齐全且无安全误报；cpp02 报出 TAINT-769fcda0），如实记录"基线未能复现缺漏"，夹具仍作为回归测试保留，继续后续任务，不阻塞。

- [ ] **Step 5: 清理基线产物（避免预查重影响 GREEN）**

Run: `rm -f .ethunter_out/taint-tree-checker/cpp01_result.md .ethunter_out/taint-tree-checker/cpp02_result.md .ethunter_out/taint-tree-checker/cpp01_tree_fixed.json .ethunter_out/taint-tree-checker/cpp02_tree_fixed.json`

---

### Task 4: SKILL.md 术语与输入解析（frontmatter / 第一章 / 2.2 / 第三章）

**Files:**
- Modify: `taint-tree-checker/SKILL.md`

- [ ] **Step 1: frontmatter description 改为双语**

Edit：
- old: `description: 使用命令 /taint-tree-checker 触发。分析C语言函数调用树（以同一入口函数为起点的多条调用链）中的外部输入（污点数据）传播路径，挖掘因未正确校验导致的安全漏洞。适用于嵌入式/底层系统代码（Linux内核驱动、UEFI/BL31/BL2/XLoader、ISP/SensorHub/GPU固件）。`
- new: `description: 使用命令 /taint-tree-checker 触发。分析C/C++语言函数调用树（以同一入口函数为起点的多条调用链）中的外部输入（污点数据）传播路径，挖掘因未正确校验导致的安全漏洞。适用于嵌入式/底层系统代码（Linux内核驱动、UEFI/BL31/BL2/XLoader、ISP/SensorHub/GPU固件）。`

- [ ] **Step 2: 第一章角色与分析范围措辞**

Edit 1：
- old: `你是一名嵌入式C代码安全分析专家。`
- new: `你是一名嵌入式C/C++代码安全分析专家。`

Edit 2：
- old: `查找函数定义、变量定义、结构体定义、宏定义时可在全项目范围内浏览搜索。`
- new: `查找函数定义、变量定义、结构体/类定义、宏定义时可在全项目范围内浏览搜索。`

- [ ] **Step 3: 2.2 字段表 func 行**

Edit：
- old: `| \`func\` | string | 函数名 |`
- new: `| \`func\` | string | 函数名（C 函数名；C++ 限定名、运算符名、lambda 名等，原样使用） |`

- [ ] **Step 4: 2.2 解析规则追加第 6、7 条**

Edit：
- old:
```
5. **file 字段路径**：每个链元素的 `file` 按 2.6 路径规范转换，转换失败（绝对路径不在 project_dir 内、规范化后含 `..` 段）在报告中报错并结束本次任务。

### 2.3 初始化输出目录
```
- new:
```
5. **file 字段路径**：每个链元素的 `file` 按 2.6 路径规范转换，转换失败（绝对路径不在 project_dir 内、规范化后含 `..` 段）在报告中报错并结束本次任务。
6. **func 字段**：`func` 为函数名字符串，可为 C 函数名、C++ 限定名（`ns::Class::method`）、运算符名（`Class::operator[]`）、lambda 名（`<lambda@rel:line>`）等任意形态；按原文字符串使用，入口一致性按字符串严格比对，不得按短名或 C 语法解析。
7. **附加字段**：链元素除 `func`/`file`/`begin_line` 外的其他字段（如 `calls`、`taint_args`、`taint_via`）一律忽略，不参与解析、校验与判定。

### 2.3 初始化输出目录
```

- [ ] **Step 5: 第三章插入定义定位步骤并顺延编号**

Edit：
- old:
```
2. 使用 Read 工具读取函数完整代码。若函数体较长，需分段读取直到函数结束。**同一函数在多条链中出现时（file 与 begin_line 相同），源码只读一次**。
3. 若某函数源码在给定文件中不存在：该函数**可能接收污点**（实参含污点或无法确认实参是否污点）→ 该链污点状态未知，跳过该链、其余链照常分析，摘要注明"函数 xxx 源码未找到，跳过该链"；**可确认不接触污点**（实参均非污点）→ 继续该链分析，摘要注明"函数 xxx 源码未找到，其不接触污点数据，分析继续"。不得因个别函数缺失而中止整棵树的分析。
4. 对于树外辅助函数：当污点数据传递到当前树之外的函数时，需在 project_dir 中搜索该函数的定义并分析其对污点数据的操作，并按 4.3 决定是否将其补入调用树。
```
- new:
```
2. 使用 Read 工具读取函数完整代码。若函数体较长，需分段读取直到函数结束。**同一函数在多条链中出现时（file 与 begin_line 相同），源码只读一次**。
3. **C/C++ 函数定义定位**：类内内联定义按花括号配对只读取该成员函数体（不得把整个类当作函数体）；类外限定名定义（`Class::method`）、构造/析构（含初始化列表、委托构造）、运算符重载、模板定义均读取至配对右花括号；`func` 形如 `<lambda@rel:line>` 时按 file+begin_line 定位 lambda 表达式并读取其函数体。若 file+begin_line 处仅有声明而无函数体（声明/定义分离、模板定义在别处），在 project_dir 中按函数名（含限定名）与签名搜索定义，找到则读取定义继续分析；确实找不到才按下一步源码缺失规则处理。
4. 若某函数源码在给定文件中不存在：该函数**可能接收污点**（实参含污点或无法确认实参是否污点）→ 该链污点状态未知，跳过该链、其余链照常分析，摘要注明"函数 xxx 源码未找到，跳过该链"；**可确认不接触污点**（实参均非污点）→ 继续该链分析，摘要注明"函数 xxx 源码未找到，其不接触污点数据，分析继续"。不得因个别函数缺失而中止整棵树的分析。
5. 对于树外辅助函数：当污点数据传递到当前树之外的函数时，需在 project_dir 中搜索该函数的定义并分析其对污点数据的操作，并按 4.3 决定是否将其补入调用树。
```

- [ ] **Step 6: 验证本任务改动**

Run:
```bash
grep -n "C/C++" taint-tree-checker/SKILL.md | head -5
grep -n "lambda@rel:line\|附加字段\|结构体/类定义" taint-tree-checker/SKILL.md
grep -n "C语言\|嵌入式C代码" taint-tree-checker/SKILL.md; true
```
Expected：第 1 条命中 description 与角色行；第 2 条各命中；第 3 条无输出。

- [ ] **Step 7: 提交**

```bash
git add taint-tree-checker/SKILL.md
git commit -m "feat: parse and locate C/C++ functions in taint-tree-checker"
```

---

### Task 5: 4.1/4.2 污点追踪规则（参数形态与传播模式）

**Files:**
- Modify: `taint-tree-checker/SKILL.md`

- [ ] **Step 1: 4.1 插入 C/C++ 参数形态段落**

Edit：
- old:
```
- 通过内核 API 获取的内部状态指针

**全局/静态变量污点全树共享**：
```
- new:
```
- 通过内核 API 获取的内部状态指针

**参数形态**：成员函数入口的隐式 `this` 指针视为内部指针，不标污点；引用参数（`T&`/`T&&`）视同指针，函数内经引用写入污染调用方实参对象，实参为污点时被引用对象在函数内保持污点；`std::string`/`std::string_view`/STL 容器参数按"指针+长度"复合体处理，内容与长度均视为污点（如污点 string 的 `.size()`、`.data()` 均为污点）。

**全局/静态变量污点全树共享**：
```

- [ ] **Step 2: 4.2（1）直接传播表追加两行**

Edit：
- old: `| 函数返回值 | \`return a;\` | 污点传播至调用方 |`
- new:
```
| 函数返回值 | `return a;` | 污点传播至调用方 |
| 引用绑定/赋值 | `T& r = a; r = tainted;` | 引用为别名，经引用写入即污染原对象（见 4.4） |
| 初始化/move | `T b{a}; b = std::move(tainted);` | 值语义传递不消除污点；move 后污点随目标对象，源对象状态不作为净化依据 |
```

- [ ] **Step 3: 4.2（2）指针与内存表追加四行**

Edit：
- old: `| memset | \`memset(ptr, val, n)\` | n污点时关注（不完整初始化） |`
- new:
```
| memset | `memset(ptr, val, n)` | n污点时关注（不完整初始化） |
| new/delete | `p = new T[tainted_n]; delete p;` | 污点控制分配大小→容量不可信；污点影响 delete 目标→任意释放风险（见 5.2） |
| 智能指针 | `up.get()/up->/*up` | 与裸指针同规则，接管对象的污点状态在解引用时保持 |
| STL 容器读写 | `v.push_back(a); v[i]=a; v.data(); v.assign(...)` | 写入污点→元素与底层缓冲区污点；`data()` 取出的缓冲区含污点；读取污点元素→结果污点 |
| 迭代器 | `it = v.begin()+tainted; *it` | 迭代器为指针等价物，污点偏移/解引用按指针规则 |
```

- [ ] **Step 4: 4.2（3）全局/静态表追加类静态成员行**

Edit：
- old: `| 全局变量读取 | \`local = g_var;\` | 若调用树内前面的函数已污染 g_var，则 local 为污点 |`
- new:
```
| 全局变量读取 | `local = g_var;` | 若调用树内前面的函数已污染 g_var，则 local 为污点 |
| 类静态成员 | `C::s = tainted;` | 同全局变量（跨链规则见 4.1） |
```

- [ ] **Step 5: 4.2（4）标题与表格扩展**

Edit 1（标题）：
- old: `#### （4）结构体与联合体`
- new: `#### （4）结构体、类与联合体`

Edit 2（表尾追加）：
- old: `| 结构体指针传递 | \`bar(&s)\` → \`void bar(struct *p)\` | p指向s，p->field写入污染s.field |`
- new:
```
| 结构体指针传递 | `bar(&s)` → `void bar(struct *p)` | p指向s，p->field写入污染s.field |
| 成员函数写入 | `void C::set(int x){ this->m = x; }` | 成员函数内经 `this` 写成员按"成员赋值"规则；污点状态绑定对象实例 |
| 成员函数调用（接收对象污点） | `tainted_obj.method();`（实参均非污点） | 接收对象为污点（对象整体或任一成员）时，被调成员函数内 `this` 所指对象保持对应污点状态并继续追踪；不得因实参无污点而不追踪 |
| 继承体系 | `class D : public B; B* p = new D; p->field` | 基类指针访问派生对象成员按实际类型映射成员；多继承/虚基类按最内层声明追踪 |
```

- [ ] **Step 6: 4.2 新增（6）面向对象与泛型传播**

Edit：
- old:
```
| `buf = alloc(tainted_size, ...)` | 分配大小由污点控制，buf 容量不可信，后续 `buf[idx]` 需校验 idx 上限 |

### 4.3 污点传播数据流构建
```
- new:
```
| `buf = alloc(tainted_size, ...)` | 分配大小由污点控制，buf 容量不可信，后续 `buf[idx]` 需校验 idx 上限 |

#### （6）面向对象与泛型传播

| 模式 | 示例 | 说明 |
|------|------|------|
| lambda/std::function 捕获 | `auto f=[&]{ use(t); }; std::function<void()> g=f;` | 捕获污点→函数对象携带污点；调用点按 4.3.1 间接调用解析 |
| 重载运算符 | `obj[tainted]`（自定义 operator[]）、`operator*`、`operator()` | 按运算符函数体语义追踪，与内置运算同规则 |
| 异常传播 | `throw tainted;` → `catch (T e) { use(e); }` | 抛出值污点→捕获变量污点；异常类型转换不消除污点 |
| 模板实例化 | `Wrapper<uint32_t> w(tainted);` | 按模板定义体分析一次（不逐实例展开），特化时按特化定义；模板参数本身不产生污点 |
| 构造/拷贝/移动语义 | 自定义拷贝构造、拷贝赋值 | 按实现逐字段判定污点，不得默认"整体复制=全部成员污点" |

### 4.3 污点传播数据流构建
```

- [ ] **Step 7: 验证本任务改动**

Run:
```bash
grep -n "参数形态\|引用绑定/赋值\|new/delete\|类静态成员\|成员函数调用（接收对象污点）\|面向对象与泛型传播" taint-tree-checker/SKILL.md
```
Expected：各命中一次（6 组新内容就位）。

- [ ] **Step 8: 提交**

```bash
git add taint-tree-checker/SKILL.md
git commit -m "feat: add C/C++ taint propagation patterns to taint-tree-checker"
```

---

### Task 6: 4.3.1/4.3.2/4.4 间接调用解析、修复树与追踪注意事项

**Files:**
- Modify: `taint-tree-checker/SKILL.md`

- [ ] **Step 1: 重写"间接调用解析"条目**

Edit：
- old: `- **间接调用解析**：通过函数指针赋值、回调注册点在 project_dir 中搜索确定目标函数。**目标可确定时必须继续追踪，不得以"数量众多/链路深"为由放弃**；规模超出上限时按"4.3.2 追踪上限"规则处理。仅当目标不可确定（穷尽搜索注册点/赋值点仍无果、运行时计算地址、外部模块无源码）或源码缺失时，该分支标注"无法追踪"并停止延伸，不臆造——**标注时必须在摘要写明已尝试的搜索方式**。**解析出的目标函数（上限内）按"调用链缺失/中断"规则补入修复树并落盘。**`
- new: `- **间接调用解析**：通过函数指针赋值、回调注册点、成员函数指针的赋值/传递点在 project_dir 中搜索确定目标函数。虚函数调用：动态类型可确定（局部具体对象、`new 具体类`/`make_shared<具体类>`、类型明确的成员或全局对象）时精确解析唯一目标；不可确定（基类指针/引用、外部来源）时枚举项目内该虚函数的全部 override（含 override/final 标注）与基类非纯虚默认实现作为分发目标，每个目标独立追踪。`std::function`/lambda 按赋值、构造、注册点解析目标，lambda 就地分析函数体；重载按实参个数/类型消解到唯一签名，无法唯一确定时枚举全部候选；模板按模板定义体分析一次（不逐实例展开），存在与调用匹配的特化定义时按特化定义分析。**目标可确定时必须继续追踪，不得以"数量众多/链路深"为由放弃**；规模超出上限时按"4.3.2 追踪上限"规则处理。仅当目标不可确定（穷尽搜索注册点/赋值点仍无果、运行时计算地址、外部模块无源码）或源码缺失时，该分支标注"无法追踪"并停止延伸，不臆造——**标注时必须在摘要写明已尝试的搜索方式**。**解析出的目标函数（上限内）按"调用链缺失/中断"规则补入修复树并落盘。**`

- [ ] **Step 2: "落盘"条目追加附加字段保留规则**

Edit：
- old: `- **落盘**：有修复时，将修复后的调用树写入 \`{project_dir}/.ethunter_out/taint-tree-checker/{TreeID}_tree_fixed.json\`，格式与输入 JSON 一致（file 字段使用规范化相对路径）；未修复则不生成该文件。不得修改输入文件。**扇出解析出的目标回调（上限内）与树外延伸链均属于修复内容，必须补入修复树落盘；超出上限的剩余回调不补入，仅在摘要逐条列出。**`
- new: `- **落盘**：有修复时，将修复后的调用树写入 \`{project_dir}/.ethunter_out/taint-tree-checker/{TreeID}_tree_fixed.json\`，格式与输入 JSON 一致（file 字段使用规范化相对路径）；未修复则不生成该文件。不得修改输入文件。**扇出解析出的目标回调（上限内）与树外延伸链均属于修复内容，必须补入修复树落盘；超出上限的剩余回调不补入，仅在摘要逐条列出。** 复制自输入的元素保留其附加字段（如 \`calls\`/\`taint_via\`）原样；修复时补写的元素只写 func/file/begin_line 三字段，不补造附加字段。`

- [ ] **Step 3: 4.3.2 扇出上限措辞覆盖 C++ 分发点**

Edit：
- old: `- **扇出上限**：单个分发点（函数表/注册回调集）最多追踪 20 个目标回调，按注册/初始化/表项顺序取前 20 个完整追踪；其余回调在摘要逐条列出（函数名+行号）。**每个分发点独立计算上限**（各自 20 个）。`
- new: `- **扇出上限**：单个分发点（虚函数候选集/函数表/注册回调集/重载候选集）最多追踪 20 个目标，按注册/初始化/表项/声明顺序取前 20 个完整追踪；其余目标在摘要逐条列出（函数名+行号）。**每个分发点独立计算上限**（各自 20 个）。`

- [ ] **Step 4: 4.4 别名分析改写与新增两条**

Edit 1（别名分析）：
- old: `- **别名分析**：同一内存地址通过不同指针访问时，任一路径的污点写入影响所有别名。`
- new: `- **别名分析**：同一内存地址通过不同指针访问时，任一路径的污点写入影响所有别名；引用与迭代器视为指针等价别名，经引用/迭代器写入同样影响被引用对象。`

Edit 2（表尾追加）：
- old: `- **状态跟踪**：跨函数追踪时维护变量污点状态（变量名、位置、状态、来源、校验），到达危险使用点前回溯确认无遗漏。`
- new:
```
- **状态跟踪**：跨函数追踪时维护变量污点状态（变量名、位置、状态、来源、校验），到达危险使用点前回溯确认无遗漏。
- **限定名区分**：namespace/类内同名函数按限定名区分（`ns1::foo` ≠ `ns2::foo`）；重载同名按 file+begin_line 区分，不得视为同一函数。
- **虚分发覆盖**：分析基类成员函数内的危险使用时，须结合 4.3.1 解析出的 override 集合，不得仅凭基类实现给出安全结论。
```

- [ ] **Step 5: 验证本任务改动**

Run:
```bash
grep -n "成员函数指针的赋值/传递点\|虚函数候选集\|引用与迭代器视为指针等价别名\|虚分发覆盖\|复制自输入的元素保留其附加字段" taint-tree-checker/SKILL.md
```
Expected：各命中一次。

- [ ] **Step 6: 提交**

```bash
git add taint-tree-checker/SKILL.md
git commit -m "feat: resolve C++ virtual dispatch and preserve repair-tree fields"
```

---

### Task 7: 5.2/5.3/5.4 危险使用与校验规则

**Files:**
- Modify: `taint-tree-checker/SKILL.md`

- [ ] **Step 1: 5.2 内存越界表追加四行**

Edit：
- old: `| 污点控制循环边界 \`for(i=0; i<tainted; i++)\` | 循环体内越界 |`
- new:
```
| 污点控制循环边界 `for(i=0; i<tainted; i++)` | 循环体内越界 |
| 容器下标 `v[tainted_idx]`（vector/array/string） | `operator[]` 不做边界检查→OOB |
| 容器长度操作 `std::copy_n(src, tainted_n, dst)`、`fill_n/assign(tainted_n)` | 污点控制拷贝/填充长度→堆/栈溢出 |
| 查找结果未判 `pos = s.find(x); buf[pos]` | npos = size_t(-1)，未检查即作索引→OOB |
| 构造传入长度 `std::string s(tainted_ptr, tainted_len)` | 长度污点→越界读 |
```

- [ ] **Step 2: 5.2 指针危险使用表追加两行**

Edit：
- old: `| 返回值未判空 \`ptr = func(tainted); ... *ptr\` | 空指针解引用 |`
- new:
```
| 返回值未判空 `ptr = func(tainted); ... *ptr` | 空指针解引用 |
| 污点对象指针虚调用 `tainted_obj->virt_method()` | 对象内存受污点控制（共享内存/DMA）时 vtable 劫持→任意代码执行 |
| 污点控制 delete `delete list[tainted_idx]`、`delete tainted_ptr` | 非预期对象释放→UAF/DF |
```

- [ ] **Step 3: 5.3 隐式校验表追加六行**

Edit：
- old: `| 类型窄化 | \`uint8_t v = tainted_uint32;\` | 截断至0~255，**非可靠校验**，仅作为缓解因素 |`
- new:
```
| 类型窄化 | `uint8_t v = tainted_uint32;` | 截断至0~255，**非可靠校验**，仅作为缓解因素 |
| .at() 访问 | `v.at(idx)` | 越界抛 out_of_range，未捕获即中止使用→内存安全层面视同已校验 |
| 异常拒绝分支 | `try{...}catch(std::out_of_range&){return;}` | catch 内拒绝使用→校验成立；若 catch 内继续使用污点→重新追踪 |
| 范围钳制 | `idx = std::clamp(idx, 0, MAX-1)` | 显式限制取值范围 |
| size() 比较 | `if (idx < v.size()) v[idx]` | 上界校验（须按 5.4 检查符号性/宽度） |
| dynamic_cast + 判空 | `if (D* d = dynamic_cast<D*>(base))` | 类型校验→类型混淆排除 |
| 类不变量校验 | 构造/Setter 中校验成员 | 构造时校验且成员之后不被污点改写→使用点已校验；成员可被外部直接改写时无效 |
```

- [ ] **Step 4: 5.4 ① 边界缺陷表追加断言行**

Edit：
- old: `| 校验常量与实际不一致 | \`if (len < 64)\` 但缓冲区为 32 | 硬编码错误常量 |`
- new:
```
| 校验常量与实际不一致 | `if (len < 64)` 但缓冲区为 32 | 硬编码错误常量 |
| 断言被编译移除 | `assert(idx < MAX)` 且编译配置定义了 NDEBUG | assert 为空操作，不构成有效校验；结合源码宏与 macro.json 判定，无法确认生效时不计为有效校验 |
```

- [ ] **Step 5: 5.4 ③ 校验对象与时序错位表追加四行**

Edit：
- old: `| 部分校验 | 校验 \`len\` 不校验 \`off\`，使用 \`buf[off+len]\` | off 独立控制 |`
- new:
```
| 部分校验 | 校验 `len` 不校验 `off`，使用 `buf[off+len]` | off 独立控制 |
| 校验与实际访问方式不一致 | 校验用 `v.at(i)`，危险使用 `v[i]` | 校验不覆盖使用点 |
| override 校验不一致 | 基类方法校验后调用虚函数，某 override 内未校验直接使用 | 按每个 override 独立判定 |
| 校验后容器状态改变 | 校验 `idx < v.size()` 后 `resize()/clear()`，再 `v[idx]` | 旧校验失效 |
| 模板特化差异 | 主模板有校验，某特化版本无校验 | 按实际特化版本判定 |
```

- [ ] **Step 6: 验证本任务改动**

Run:
```bash
grep -n "容器下标 \`v\[tainted_idx\]\`\|污点对象指针虚调用\|\.at() 访问\|断言被编译移除\|override 校验不一致" taint-tree-checker/SKILL.md
```
Expected：各命中一次。

- [ ] **Step 7: 提交**

```bash
git add taint-tree-checker/SKILL.md
git commit -m "feat: add C++ dangerous-use and validation rules to taint-tree-checker"
```

---

### Task 8: 7.1/7.4 报告与 9.1/9.2 自检，全文一致性检查

**Files:**
- Modify: `taint-tree-checker/SKILL.md`

- [ ] **Step 1: 7.1 哈希函数名规则**

Edit：
- old: `**起始行号为漏洞关键行号的起始行**（与 7.4 模板的关键行号字段一致），不是函数定义行。`
- new: `**起始行号为漏洞关键行号的起始行**（与 7.4 模板的关键行号字段一致），不是函数定义行。**函数名取树文件 \`func\` 字段原文**（C++ 限定名如 \`Class::method\`、运算符名、lambda 名均原样参与哈希）；树外函数的函数名使用源码中的限定名。`

- [ ] **Step 2: 7.4 模板代码片段围栏与所在函数示例**

Edit 1（代码围栏）：
- old: `#### 关键代码片段` 之后的围栏语言标记 `c`（模板中唯一一处）
- new: 围栏语言标记改为 `cpp`

实现方式（Edit）：
- old: `\`\`\`c\n// 标注出污点变量和危险使用点`
- new: `\`\`\`cpp\n// 标注出污点变量和危险使用点`

Edit 2（所在函数行）：
- old: `| **所在函数** | function_name |`
- new: `| **所在函数** | function_name（C++ 成员函数写限定名，如 Class::method） |`

Edit 3（攻击路径函数名规则）：
- old: `- \`文件:行号  函数名()\`。同文件连续时后续步骤只写 \`:行号\`；跨文件时补全规范化相对路径 \`src/file.c:行号\`。`
- new: `- \`文件:行号  函数名()\`。同文件连续时后续步骤只写 \`:行号\`；跨文件时补全规范化相对路径 \`src/file.c:行号\`。函数名使用树文件 \`func\` 字段原文，C++ 限定名（如 \`Class::method\`）原样书写。`

- [ ] **Step 3: 9.1 思维陷阱表追加六行**

Edit：
- old: `| "这个漏洞在两条链里都发现了，各报一次" | 树内同 ID 漏洞（同 file:func:line）合并报告一次，攻击路径须选取确实可达的链 |`
- new:
```
| "这个漏洞在两条链里都发现了，各报一次" | 树内同 ID 漏洞（同 file:func:line）合并报告一次，攻击路径须选取确实可达的链 |
| "虚函数只看基类实现就够了" | 必须按 4.3.1 枚举 override，逐目标独立判定校验 |
| "vector[]/string[] 会做边界检查" | `operator[]` 不检查，只有 `.at()` 抛异常；按 5.2/5.3 区分 |
| "引用传参不会污染调用方对象" | 引用是别名，经引用写入即污染源对象 |
| "同名重载随便挑一个" | 按实参签名消解；不唯一时枚举全部候选，不得随意取舍 |
| "模板代码没法分析" | 按模板定义体分析一次（特化按特化定义），可确定则必须追踪 |
| "assert 一定生效" | C++ 的 assert 在 NDEBUG 下被移除，结合 macro.json 判定 |
```

- [ ] **Step 4: 9.2 边缘情况表追加三行**

Edit：
- old: `| 间接调用扇出超出上限（深度>10 或单分发点回调>20） | 按"4.3.2 追踪上限"规则停止延伸，摘要逐条列出未深挖项（函数名+行号）；超限回调不补入修复树，其余分支继续追踪，已追踪部分照常分析 |`
- new:
```
| 间接调用扇出超出上限（深度>10 或单分发点回调>20） | 按"4.3.2 追踪上限"规则停止延伸，摘要逐条列出未深挖项（函数名+行号）；超限回调不补入修复树，其余分支继续追踪，已追踪部分照常分析 |
| 给定 file+begin_line 只有声明没有定义 | 先在全项目按函数名（含限定名）与签名搜索定义，找到则继续分析；找不到按源码缺失规则处理 |
| 虚函数 override 集合为空（外部库无源码） | 按"间接调用目标不可确定"标注无法追踪，摘要写明已搜索范围 |
| 重载候选无法唯一确定 | 枚举全部候选按扇出上限处理，摘要逐候选给结论 |
```

- [ ] **Step 5: 全文一致性检查**

Run:
```bash
grep -n "taint_path_walker\|taint-path-walker\|上游工具" taint-tree-checker/SKILL.md; true
grep -n "适配\|C++ 支持\|支持 C++\|升级" taint-tree-checker/SKILL.md; true
grep -n "C语言\|嵌入式C代码" taint-tree-checker/SKILL.md; true
grep -c "C/C++\|C++" taint-tree-checker/SKILL.md
```
Expected：前三条无输出（"升级"仅在排除清单"无安全升级的信息泄露"中出现，若命中该项亦认可）；第 4 条输出 ≥ 20（C++ 规则已融入）。

- [ ] **Step 6: 提交**

```bash
git add taint-tree-checker/SKILL.md
git commit -m "feat: update taint-tree-checker report and self-check rules for C/C++"
```

---

### Task 9: 重跑 cpp_tree_test 并核对（GREEN），入库预期结果

**Files:**
- 产出: `{仓库根}/.ethunter_out/taint-tree-checker/cpp01_result.md`
- Create（入库）: `test_fixtures/cpp_tree_test/.ethunter_out/taint-tree-checker/cpp01_result.md`

- [ ] **Step 1: 删除旧结果（预查重）**

Run: `rm -f .ethunter_out/taint-tree-checker/cpp01_result.md .ethunter_out/taint-tree-checker/cpp01_tree_fixed.json`

- [ ] **Step 2: 按修改后 SKILL.md 语义执行完整分析**

调用 taint-tree-checker（project_dir=仓库根，tree_file=`test_fixtures/cpp_tree_test/cpp01.json`）。

- [ ] **Step 3: 核对报告硬指标**

Read `{仓库根}/.ethunter_out/taint-tree-checker/cpp01_result.md`，逐项核对：

1. 结论 = "发现 5 个安全漏洞"。
2. 漏洞 ID 集合恰为：`TAINT-9954720c`（UartBus::transfer:35）、`TAINT-72bdbdf8`（Sensor::process:46）、`TAINT-dd5f4200`（Sensor::run:50）、`TAINT-bacf4271`（bump_ref:54）、`TAINT-753dbb61`（cpp_entry:66），各一次。
3. 不含"源码未找到"（限定名/类外定义均定位成功）。
4. 不含对 `vec.at(idx)`（第 65 行）与 `SpiBus::transfer`（第 30-31 行已校验）的漏洞上报。
5. 摘要中各链有覆盖结论，无"无法追踪"滥用。
6. 仓库根 `.ethunter_out/taint-tree-checker/cpp01_tree_fixed.json` 不应存在（输入树已覆盖全部污点调用关系，无需修复）。

**任一指标不符，进入 debugging：先核对报告结论是否确有规则支撑（若分析正确但规则文案未被执行，修文案；若分析错误，修执行），修复后从 Step 1 重跑。不得为凑预期而伪造输出。**

- [ ] **Step 4: 复制预期结果到夹具目录并入库**

```bash
mkdir -p test_fixtures/cpp_tree_test/.ethunter_out/taint-tree-checker
cp .ethunter_out/taint-tree-checker/cpp01_result.md test_fixtures/cpp_tree_test/.ethunter_out/taint-tree-checker/
git add -f test_fixtures/cpp_tree_test/.ethunter_out/taint-tree-checker/cpp01_result.md
git commit -m "test: add expected report for cpp_tree_test fixture"
```

---

### Task 10: 重跑 cpp_virtual_repair 并核对（GREEN），入库预期结果

**Files:**
- 产出: `{仓库根}/.ethunter_out/taint-tree-checker/cpp02_result.md`、`cpp02_tree_fixed.json`
- Create（入库）: `test_fixtures/cpp_virtual_repair/.ethunter_out/taint-tree-checker/cpp02_result.md`、`cpp02_tree_fixed.json`

- [ ] **Step 1: 删除旧结果（预查重）**

Run: `rm -f .ethunter_out/taint-tree-checker/cpp02_result.md .ethunter_out/taint-tree-checker/cpp02_tree_fixed.json`

- [ ] **Step 2: 按修改后 SKILL.md 语义执行完整分析**

调用 taint-tree-checker（project_dir=仓库根，tree_file=`test_fixtures/cpp_virtual_repair/cpp02.json`）。

- [ ] **Step 3: 核对报告与修复树硬指标**

Read 报告与 `cpp02_tree_fixed.json`，逐项核对：

1. 结论 = "发现 1 个安全漏洞"，ID = `TAINT-769fcda0`（UartBus::transfer:34），仅一次。
2. 摘要逐目标给出结论：BusBase::transfer 校验后净化；SpiBus::transfer 校验后净化；UartBus::transfer 到达危险使用点。
3. 不得将 `bus_driver` 第 46 行 `g_bus->transfer(...)` 本身报为 vtable 劫持/污点指针解引用（`g_bus` 非污点；污点仅 `len`）。
4. `cpp02_tree_fixed.json` 存在，链集合 = 以下 3 条（file 均为 `test_fixtures/cpp_virtual_repair/test.cpp`，顺序不限）：
   - `bus_driver`(begin_line 45) → `BusBase::transfer`(23)
   - `bus_driver`(45) → `SpiBus::transfer`(28)
   - `bus_driver`(45) → `UartBus::transfer`(33)

**任一指标不符，进入 debugging（同 Task 9 原则）；修复后从 Step 1 重跑。**

- [ ] **Step 4: 复制预期结果到夹具目录并入库**

```bash
mkdir -p test_fixtures/cpp_virtual_repair/.ethunter_out/taint-tree-checker
cp .ethunter_out/taint-tree-checker/cpp02_result.md .ethunter_out/taint-tree-checker/cpp02_tree_fixed.json \
   test_fixtures/cpp_virtual_repair/.ethunter_out/taint-tree-checker/
git add -f test_fixtures/cpp_virtual_repair/.ethunter_out/taint-tree-checker/cpp02_result.md \
           test_fixtures/cpp_virtual_repair/.ethunter_out/taint-tree-checker/cpp02_tree_fixed.json
git commit -m "test: add expected results for cpp_virtual_repair fixture"
```

---

### Task 11: C 回归（六个既有夹具）

**Files:**
- 回归比对: `test_fixtures/{tree_test,tree_repair,callback_fanout,fanout_limit,insufficient_check,multi_call_site}/`

- [ ] **Step 1: 备份既有夹具输出**

```bash
for d in tree_test tree_repair callback_fanout fanout_limit insufficient_check multi_call_site; do
  rm -rf /tmp/regress_$d
  cp -a test_fixtures/$d/.ethunter_out /tmp/regress_$d
done
```

- [ ] **Step 2: 逐个重跑（每次先删仓库根旧结果）**

对每个夹具执行：project_dir=仓库根、tree_file=对应 JSON；重跑前 `rm -f .ethunter_out/taint-tree-checker/{TreeID}_result.md` 与对应 `_tree_fixed.json`。

| 夹具 | tree_file | TreeID | 预期漏洞 ID 集合 |
|------|-----------|--------|------------------|
| tree_test | test_fixtures/tree_test/ef4ebf80.json | ef4ebf80 | {TAINT-40d186a9, TAINT-ab07c1bd} |
| tree_repair | test_fixtures/tree_repair/repair01.json | repair01 | {TAINT-4c66bf8c}；修复树与备份一致 |
| callback_fanout | test_fixtures/callback_fanout/fanout01.json | fanout01 | {TAINT-8bbf8d43, TAINT-1094c181}；修复树 4 条链 |
| fanout_limit | test_fixtures/fanout_limit/fanout_limit01.json | fanout_limit01 | {TAINT-3ecf115e, TAINT-471514e7} |
| insufficient_check | test_fixtures/insufficient_check/bypass01.json | bypass01 | {TAINT-750088e3, TAINT-c633b1c9} |
| multi_call_site | test_fixtures/multi_call_site/multi01.json | multi01 | {TAINT-a60f84b3} |

- [ ] **Step 3: 回归比对**

Run:
```bash
for id in ef4ebf80 repair01 fanout01 fanout_limit01 bypass01 multi01; do
  echo "== $id"
  grep -o "TAINT-[0-9a-f]\{8\}" .ethunter_out/taint-tree-checker/${id}_result.md | sort -u
done
diff test_fixtures/tree_repair/.ethunter_out/taint-tree-checker/repair01_tree_fixed.json \
     /tmp/regress_tree_repair/taint-tree-checker/repair01_tree_fixed.json && echo REPAIR_TREE_IDENTICAL
```
Expected：各 ID 集合与上表一致；`REPAIR_TREE_IDENTICAL`。若出现新报/漏报/ID 变化，进入 debugging：确认是规则文案引起的行为变化（需修正 SKILL.md 并重跑受影响的 C 夹具与两个 C++ 夹具）还是执行波动（重跑观察），**不得修改既有 C 夹具的预期报告来迁就结果**。

- [ ] **Step 4: 清理仓库根产物并确认夹具输出未被改动**

```bash
rm -rf .ethunter_out/taint-tree-checker
git status --short
```
Expected：`test_fixtures/` 下无改动；仅剩未跟踪的 `rr1.txt`、`rr2.txt`（以及本计划此前任务的提交已入库内容）。

---

### Task 12: 收尾自检

- [ ] **Step 1: 全文约束复查**

Run:
```bash
grep -n "taint_path_walker\|taint-path-walker\|上游工具" taint-tree-checker/SKILL.md; true
grep -n "适配\|C++ 支持\|新增" taint-tree-checker/SKILL.md; true
grep -n "C语言\|嵌入式C代码" taint-tree-checker/SKILL.md; true
git log --oneline -8
git status --short
```
Expected：前三条无输出；提交历史包含本计划 9 个提交（2 夹具 + 5 SKILL.md + 2 预期结果，回归无提交）；工作区干净（除 rr1.txt/rr2.txt）。

- [ ] **Step 2: 报告契约抽查**

Run:
```bash
grep -n "所在文件\|所在函数" test_fixtures/cpp_tree_test/.ethunter_out/taint-tree-checker/cpp01_result.md | head -10
python3 - <<'EOF'
import re, hashlib, glob
for f in sorted(glob.glob('test_fixtures/cpp_*/.ethunter_out/taint-tree-checker/*_result.md')):
    txt = open(f, encoding='utf-8').read()
    for b in re.split(r'### 漏洞 TAINT-', txt)[1:]:
        vid = b[:8]
        mf = re.search(r'\|\s*\*\*所在文件\*\*\s*\|\s*(\S+)\s*\|', b)
        mfn = re.search(r'\|\s*\*\*所在函数\*\*\s*\|\s*([^\s|]+)', b)
        ml = re.search(r'\|\s*\*\*关键行号\*\*\s*\|\s*(\d+)', b)
        expect = hashlib.sha256(f"{mf.group(1)}:{mfn.group(1)}:{ml.group(1)}".encode()).hexdigest()[:8]
        assert vid == expect, f"{f}: TAINT-{vid} != TAINT-{expect}"
    print("OK", f)
EOF
```
Expected：报告包含规范化相对路径的 `所在文件`；脚本输出 2 行 `OK ...`，无断言失败。

- [ ] **Step 3: 完成**

计划结束。产出：SKILL.md C/C++ 双语分析能力（5 次提交）、两个 C++ 夹具（2 次提交）、两份预期结果（2 次提交）、六个 C 夹具回归通过（无提交）。不 push，等待用户指示后再推 `origin dev`。
