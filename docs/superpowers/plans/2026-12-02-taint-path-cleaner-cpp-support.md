# taint-path-cleaner C++ 支持（tree-checker 报告输入）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将 taint-path-cleaner 的输入正式改为 taint-tree-checker 报告，并按完整常用 C++ 扩展去误报复核规则；新增 cpp_cleaner 夹具验证 2 正报 + 3 误报，C 报告判定零回归。

**Architecture:** 纯提示词改造：就地扩展 `taint-path-cleaner/SKILL.md`（角色/输入解析、类型门禁、4.1 路径可达性、4.2 隐式校验、4.3 安全影响、7.1/7.2 自检），不做结构重组；新增 `test_fixtures/cpp_cleaner/`（tree-checker 风格输入报告 + 预期正报/误报输出）。TDD 顺序：建夹具 → 旧技能基线（RED，含 C 基线）→ 改 SKILL.md → GREEN → C 回归。

**Tech Stack:** Markdown 提示词文件；验证方式为在 Claude Code 会话中按 SKILL.md 语义执行 cleaner 并核对输出文件；bash/python3 校验；git 提交。

**Spec:** `docs/superpowers/specs/2026-12-02-taint-path-cleaner-cpp-support-design.md`

**工作目录:** `/home/admin/cc/wksp/siakam_security_skills/taint_path_checker`（dev 分支；全部相对路径以此为根；不 push）

---

## 执行约定

- **执行方式**：执行者即分析者——按 `taint-path-cleaner/SKILL.md` 当前语义对输入报告逐漏洞执行去误报复核。`.claude/skills/taint-path-cleaner/SKILL.md` 是指向 `taint-path-cleaner/SKILL.md` 的符号链接，修改主文件即生效。
- **运行参数**：project_dir = 仓库根；result_file = `test_fixtures/cpp_cleaner/cppclean01_result.md`（C 回归用 `test_fixtures/tree_test/.ethunter_out/taint-tree-checker/ef4ebf80_result.md`）。
- **输出落点**：cleaner 写入仓库根 `.ethunter_out/taint-path-cleaner/{Vulns,FPs}/`；核对通过后复制到 `test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/` 并用 `git add -f` 入库。
- **预查重**：每次运行前删除仓库根 `.ethunter_out/taint-path-cleaner/`（否则已存在的判定文件会被跳过）。
- **提交**：每任务末提交到 dev 分支，不 push。

## Global Constraints

- SKILL.md 正文**严禁**出现 `taint_path_walker` / `taint-path-walker` 或任何上游工具名。
- SKILL.md **严禁**出现"新增/适配/扩展/升级 C++"等历史性表述；呈现为原生 C/C++ 双语 skill。
- 输入契约：`<result_file>` 为 taint-tree-checker 报告（`{TreeID}_result.md`）；path-checker 报告不再作为常规输入承诺；报告中的附加结构（分析情况、是否链外、限定名、cpp 围栏）按字段正常解析。
- 输出契约不变：`.ethunter_out/taint-path-cleaner/{Vulns,FPs}/TAINT-{VulnID}.md`；正报保留原始报告内容 + "去误报分析结论"；误报记录 ID/判定结果/误报原因。
- 判定原则不变：宁可漏报不要误报；每个判定有代码证据。
- 不修改 `taint-tree-checker/`、`taint-path-checker/`；现有 C 报告判定不得变化。

## Review Focus

1. **输入来源切换**：tree-checker 报告（TreeID、分析情况、是否链外、限定名）必须被正常解析与复核，不因旧"callchainID/path-checker"措辞误读。→ Task 1 + Task 8
2. **`.at()` 误报判定**：报告声称 `vec.at(idx)` OOB 时必须识别边界检查并判误报。→ Task 1 + Task 8（FP1）
3. **vtable 劫持明线**：仅数据成员为污点、对象存储/vptr 不受控的"虚调用"声称必须判误报。→ Task 1 + Task 8（FP3）
4. **override 校验独立**：同族两个 override 一个校验完备（FP）、一个无校验（TP），不得互相套用校验结论。→ Task 1 + Task 8（FP2 vs TP1）
5. **类外成员函数 + 接收对象污点**：`Sensor::run` 经 `this` 读取污点成员，路径可达性必须成立并判正报。→ Task 1 + Task 8（TP2）

---

### Task 1: 创建 cpp_cleaner 夹具（输入报告 cppclean01_result.md）

**Files:**
- Create: `test_fixtures/cpp_cleaner/cppclean01_result.md`

- [ ] **Step 1: 创建目录**

Run: `mkdir -p test_fixtures/cpp_cleaner`

- [ ] **Step 2: 写入输入报告（逐字节与下行一致；5 个漏洞：2 正报 + 3 误报）**

文件 `test_fixtures/cpp_cleaner/cppclean01_result.md`：

````markdown
# 污点树分析报告

- **调用树ID**：cppclean01
- **分析时间**：2026-12-02 12:00:00
- **结论**：发现 5 个安全漏洞

## 分析情况

调用树共含 5 条链（入口函数 `cpp_entry`，参数 `sel`、`idx`、`len` 均为外部输入）。各链均纳入数据流追踪；调用树未修复。

## 漏洞列表

### 漏洞 TAINT-9954720c

| 字段 | 内容 |
|------|------|
| **漏洞ID** | TAINT-9954720c |
| **类型** | Buffer Overflow（OOB Write） |
| **所在文件** | test_fixtures/cpp_tree_test/test.cpp |
| **所在函数** | UartBus::transfer |
| **关键行号** | 35 |
| **是否链外** | 否 |

#### 漏洞描述

外部输入 `len` 未经校验即作为循环上界写入全局缓冲区 `g_buf`（大小 64），可造成全局缓冲区越界写。

#### 漏洞原理

入口 `case 1` 将污点 `len` 传入 `UartBus::transfer`；函数内 `for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];` 直接以污点 `len` 作为循环上界，无上界校验。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:57  cpp_entry()
[2]   :61             UartBus::transfer()  ← 触发点
```

#### 关键代码片段

```cpp
/* test_fixtures/cpp_tree_test/test.cpp:34 */
void UartBus::transfer(const uint8_t *data, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];  /* len 无校验 */
}
```

#### 修复建议

循环前增加 `if (len > BUF_SIZE) return;`。

### 漏洞 TAINT-dd5f4200

| 字段 | 内容 |
|------|------|
| **漏洞ID** | TAINT-dd5f4200 |
| **类型** | Buffer Overflow（OOB Write） |
| **所在文件** | test_fixtures/cpp_tree_test/test.cpp |
| **所在函数** | Sensor::run |
| **关键行号** | 50 |
| **是否链外** | 否 |

#### 漏洞描述

污点 `idx` 写入对象成员 `m_idx` 后，成员函数 `run()` 读取该成员时未校验即作全局缓冲区下标，造成越界写。

#### 漏洞原理

入口 `case 3` 执行 `Sensor s; s.m_idx = idx; s.run();`，污点经对象成员进入 `Sensor::run`；函数内 `g_buf[m_idx] = 0xAA;` 无任何校验。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:57  cpp_entry()
[2]   :63             Sensor::run()  ← 触发点
```

#### 关键代码片段

```cpp
/* test_fixtures/cpp_tree_test/test.cpp:49 */
void Sensor::run() {
    g_buf[m_idx] = 0xAA;  /* m_idx 为污点成员，无校验 */
}
```

#### 修复建议

在 `run()` 内对 `m_idx` 做上界校验。

### 漏洞 TAINT-266bed18

| 字段 | 内容 |
|------|------|
| **漏洞ID** | TAINT-266bed18 |
| **类型** | Buffer Overflow（OOB Write） |
| **所在文件** | test_fixtures/cpp_tree_test/test.cpp |
| **所在函数** | cpp_entry |
| **关键行号** | 65 |
| **是否链外** | 否 |

#### 漏洞描述

外部输入 `idx` 未经校验直接作为 `std::vector` 下标写入，造成越界写。

#### 漏洞原理

入口 `case 5` 执行 `vec.at(idx) = 0xDD;`，`idx` 为污点且未校验。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:65  cpp_entry()  ← 触发点
```

#### 关键代码片段

```cpp
/* test_fixtures/cpp_tree_test/test.cpp:65 */
    case 5: { vec.at(idx) = 0xDD; break; }
```

#### 修复建议

对 `idx` 增加上界校验。

### 漏洞 TAINT-0691a832

| 字段 | 内容 |
|------|------|
| **漏洞ID** | TAINT-0691a832 |
| **类型** | Buffer Overflow（OOB Write） |
| **所在文件** | test_fixtures/cpp_tree_test/test.cpp |
| **所在函数** | SpiBus::transfer |
| **关键行号** | 31 |
| **是否链外** | 否 |

#### 漏洞描述

外部输入 `len` 用于控制循环上界写入全局缓冲区，造成越界写。

#### 漏洞原理

入口 `case 0` 将污点 `len` 传入 `SpiBus::transfer`；函数内以 `len` 作为循环上界写 `g_buf`。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:57  cpp_entry()
[2]   :60             SpiBus::transfer()  ← 触发点
```

#### 关键代码片段

```cpp
/* test_fixtures/cpp_tree_test/test.cpp:31 */
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];
```

#### 修复建议

循环前增加 `if (len > BUF_SIZE) return;`。

### 漏洞 TAINT-bc5f6a34

| 字段 | 内容 |
|------|------|
| **漏洞ID** | TAINT-bc5f6a34 |
| **类型** | 任意代码执行（Vtable 劫持） |
| **所在文件** | test_fixtures/cpp_tree_test/test.cpp |
| **所在函数** | cpp_entry |
| **关键行号** | 61 |
| **是否链外** | 否 |

#### 漏洞描述

污点数据控制的对象指针发起虚调用 `b.transfer(g_buf, len)`，可劫持 vtable 实现任意代码执行。

#### 漏洞原理

入口 `case 1` 中 `b` 为对象指针，`b.transfer(...)` 为虚函数调用，`len` 为污点，攻击者可控制 vtable 指针。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:61  cpp_entry()  ← 触发点
```

#### 关键代码片段

```cpp
/* test_fixtures/cpp_tree_test/test.cpp:61 */
    case 1: { UartBus b; b.transfer(g_buf, len); break; }
```

#### 修复建议

对 `len` 做校验，并确认对象指针来源可信。
````

- [ ] **Step 3: 校验报告结构、字段与预计算 ID**

Run:
```bash
python3 - <<'EOF'
import re
t = open('test_fixtures/cpp_cleaner/cppclean01_result.md', encoding='utf-8').read()
assert '- **调用树ID**：cppclean01' in t
assert '**结论**：发现 5 个安全漏洞' in t
ids = re.findall(r'### 漏洞 (TAINT-[0-9a-f]{8})', t)
assert ids == ['TAINT-9954720c','TAINT-dd5f4200','TAINT-266bed18','TAINT-0691a832','TAINT-bc5f6a34'], ids
for field in ('**类型**','**所在文件**','**所在函数**','**关键行号**','**是否链外**'):
    assert t.count(field) == 5, (field, t.count(field))
print('REPORT_OK')
EOF
```
Expected: `REPORT_OK`

- [ ] **Step 4: 提交夹具**

```bash
git add test_fixtures/cpp_cleaner/cppclean01_result.md
git commit -m "test: add cpp_cleaner fixture report for C++ FP analysis"
```

---

### Task 2: 基线运行（RED：C++ 判定缺漏 + C 判定基线）

**Files:**
- 产出（不入库）: `/tmp/cleaner_cpp_baseline/`、`/tmp/cleaner_c_baseline/`

- [ ] **Step 1: 运行当前 cleaner 处理 C++ 报告**

删除仓库根旧输出后，按当前（未修改）SKILL.md 语义处理 `test_fixtures/cpp_cleaner/cppclean01_result.md`（project_dir=仓库根），逐漏洞完成判定。

- [ ] **Step 2: 保存 C++ 基线并记录判定集合**

Run:
```bash
rm -rf /tmp/cleaner_cpp_baseline && cp -a .ethunter_out/taint-path-cleaner /tmp/cleaner_cpp_baseline
echo "Vulns:"; ls /tmp/cleaner_cpp_baseline/Vulns 2>/dev/null
echo "FPs:"; ls /tmp/cleaner_cpp_baseline/FPs 2>/dev/null
```
记录每个 ID 的判定（正报/误报），特别关注：
1. `TAINT-266bed18`（`.at()` 声称 OOB）是否被正确判误报；
2. `TAINT-bc5f6a34`（vtable 劫持声称）是否被正确判误报；
3. `TAINT-0691a832`（SpiBus 有校验）是否判误报、`TAINT-9954720c`（UartBus 无校验）是否判正报；
4. `TAINT-dd5f4200`（接收对象污点）是否判正报。

判定分支：若基线已完全匹配 GREEN 预期（Vulns={9954720c,dd5f4200}，FPs={266bed18,0691a832,bc5f6a34}），如实记录"基线未能复现缺漏"，夹具仍作为回归测试，继续后续任务，不阻塞。

- [ ] **Step 3: 运行当前 cleaner 处理 C 报告并保存基线**

删除仓库根旧输出后，处理 `test_fixtures/tree_test/.ethunter_out/taint-tree-checker/ef4ebf80_result.md`，随后：

Run:
```bash
rm -rf /tmp/cleaner_c_baseline && cp -a .ethunter_out/taint-path-cleaner /tmp/cleaner_c_baseline
echo "Vulns:"; ls /tmp/cleaner_c_baseline/Vulns 2>/dev/null
echo "FPs:"; ls /tmp/cleaner_c_baseline/FPs 2>/dev/null
```
记录每个 ID（TAINT-40d186a9、TAINT-ab07c1bd）的判定，作为 C 回归基准。

- [ ] **Step 4: 清理仓库根产物**

Run: `rm -rf .ethunter_out/taint-path-cleaner`

---

### Task 3: SKILL.md 角色与输入解析（frontmatter / 第一章 / 2.1 / 2.2）

**Files:**
- Modify: `taint-path-cleaner/SKILL.md`

- [ ] **Step 1: description 改为 tree-checker 输入**

Edit：
- old: `description: 使用命令 /taint-path-cleaner 触发。当 taint-path-checker 产生漏洞报告后，需要逐一审查漏洞是否为误报时使用。适用于嵌入式/底层系统代码（Linux内核驱动、UEFI/BL31/BL2/XLoader、ISP/SensorHub/GPU固件）安全审计报告的精化阶段。`
- new: `description: 使用命令 /taint-path-cleaner 触发。当 taint-tree-checker 产生漏洞报告后，需要逐一审查漏洞是否为误报时使用。适用于嵌入式/底层系统代码（Linux内核驱动、UEFI/BL31/BL2/XLoader、ISP/SensorHub/GPU固件）安全审计报告的精化阶段。`

- [ ] **Step 2: 第一章角色改为 C/C++ 与 tree-checker**

Edit：
- old: `你是一名嵌入式C代码安全分析专家，专门负责对污点路径安全检查器（taint-path-checker）产生的漏洞报告进行去误报分析。`
- new: `你是一名嵌入式C/C++代码安全分析专家，专门负责对污点树安全检查器（taint-tree-checker）产生的漏洞报告进行去误报分析。`

- [ ] **Step 3: 2.1 输入文件说明**

Edit：
- old: `- \`<result_file>\`：taint-path-checker 产生的漏洞报告文件，格式为 Markdown。文件名遵循约定 \`{callchainID}_result.md\`。`
- new: `- \`<result_file>\`：taint-tree-checker 产生的漏洞报告文件，格式为 Markdown。文件名遵循约定 \`{TreeID}_result.md\`。`

- [ ] **Step 4: 2.2 第 1 步 ID 措辞**

Edit：
- old: `1. 读取报告的 callchainID 和结论。`
- new: `1. 读取报告的调用树ID（TreeID）和结论。`

- [ ] **Step 5: 2.2 第 3 步后补充字段形态说明**

Edit：
- old:
```
   - 每个漏洞分析完成后即时写入独立的输出文件，禁止将多个漏洞的结果合并到同一文件中。
```
- new:
```
   - 每个漏洞分析完成后即时写入独立的输出文件，禁止将多个漏洞的结果合并到同一文件中。
   - 报告中函数名可为 C++ 限定名（如 `ns::Class::method`、`Class::operator[]`、lambda 名），代码片段语言标记可能为 `cpp`；按字段内容解析，不依赖固定函数名形态。
```

- [ ] **Step 6: 验证本任务改动**

Run:
```bash
grep -n "taint-tree-checker\|TreeID\|C/C++" taint-path-cleaner/SKILL.md
grep -n "taint-path-checker\|callchainID" taint-path-cleaner/SKILL.md; true
```
Expected：第 1 条命中 4 处（description、角色、2.1、2.2）；第 2 条无输出。

- [ ] **Step 7: 提交**

```bash
git add taint-path-cleaner/SKILL.md
git commit -m "feat: accept taint-tree-checker reports in taint-path-cleaner"
```

---

### Task 4: 3.1/3.3 漏洞类型门禁（C++ 代码执行映射）

**Files:**
- Modify: `taint-path-cleaner/SKILL.md`

- [ ] **Step 1: 3.1 关注类型新增一行**

Edit：
- old: `- 格式化字符串漏洞（Format string vulnerabilities）`
- new:
```
- 格式化字符串漏洞（Format string vulnerabilities）
- 控制流劫持/任意代码执行（含 vtable 劫持、函数指针/虚调用劫持）
```

- [ ] **Step 2: 3.3 补充 C++ 类型标签映射**

Edit：
- old: `  4. 若代码行为实际匹配 3.1 中的类型（如 checker 标为"内存泄漏"但代码实际为释放后使用）→ 以实际行为重新归类，进入第四章深度复核。`
- new:
```
  4. 若代码行为实际匹配 3.1 中的类型（如 checker 标为"内存泄漏"但代码实际为释放后使用）→ 以实际行为重新归类，进入第四章深度复核。

报告中"vtable 劫持/Code Execution"等 C++ 类型标签按 3.1 的"控制流劫持/任意代码执行"归类；标签与代码实际行为不一致时，以代码行为为准。
```

- [ ] **Step 3: 验证并提交**

Run: `grep -n "控制流劫持\|vtable 劫持\|Code Execution" taint-path-cleaner/SKILL.md`
Expected：命中 2 行（3.1 一行、3.3 一行）。

```bash
git add taint-path-cleaner/SKILL.md
git commit -m "feat: map C++ code-execution findings in cleaner type gate"
```

---

### Task 5: 4.1 触发路径可达性（C++ 定位与调用关系）

**Files:**
- Modify: `taint-path-cleaner/SKILL.md`

- [ ] **Step 1: 4.1 定位源代码追加 C++ 子条**

Edit：
- old:
```
   - 若文件不存在且函数语义无法推断（自定义函数、无公开文档的内部 API），注明"源码缺失无法验证"，按误报处理。
```
- new:
```
   - 若文件不存在且函数语义无法推断（自定义函数、无公开文档的内部 API），注明"源码缺失无法验证"，按误报处理。
   - C++ 定义定位：函数为限定名时按 file+行号定位；类内内联定义只读取该成员函数体（按花括号配对，不得把整个类当函数体），类外限定名定义、构造/析构、运算符重载、模板读取至配对右花括号；仅找到声明而无函数体时，在全项目按名字（含限定名）与签名搜索定义，找不到再按"源码缺失无法验证"处理；lambda 节点按 file+行号定位。
```

- [ ] **Step 2: 4.1 第 2 步确认调用关系追加 C++ 语义**

Edit：
- old: `2. **确认调用关系**：逐步骤确认调用关系——被调用函数是否确实在调用函数中被引用。`
- new: `2. **确认调用关系**：逐步骤确认调用关系——被调用函数是否确实在调用函数中被引用。C++ 调用按实际语义核对：成员函数（隐式 \`this\`）、虚调用（基类指针/引用调用时，确认报告指名的 override 或基类默认实现确实属于该分发集合）、重载（按实参个数/类型消解到唯一签名）、构造/析构（含按值传参、成员初始化列表、临时对象等隐式调用）、运算符重载、lambda/\`std::function\`/成员函数指针（按赋值、构造、注册点解析目标）、模板（按模板定义体一次，特化按特化定义）。`

- [ ] **Step 3: 4.1 第 5 步路径补全追加 C++ 枚举**

Edit：
- old: `5. 若攻击路径中调用关系不成立，应先尝试自行补全路径（搜索函数引用、追踪间接调用）。仅当补全后调用关系仍不成立，或入口函数确认不可被外部触发，该漏洞按误报处理。`
- new: `5. 若攻击路径中调用关系不成立，应先尝试自行补全路径（搜索函数引用、追踪间接调用；C++ 虚调用不可静态确定时枚举项目内全部重写实现与基类非纯虚默认实现，重载候选逐一核对，模板按定义体核对）。仅当补全后调用关系仍不成立，或入口函数确认不可被外部触发，该漏洞按误报处理。`

- [ ] **Step 4: 验证并提交**

Run: `grep -n "C++ 定义定位\|C++ 调用按实际语义核对\|重载候选逐一核对" taint-path-cleaner/SKILL.md`
Expected：各命中一次。

```bash
git add taint-path-cleaner/SKILL.md
git commit -m "feat: locate C/C++ definitions and resolve C++ calls in cleaner reachability"
```

---

### Task 6: 4.2 校验存在性（C++ 隐式校验与复核原则）

**Files:**
- Modify: `taint-path-cleaner/SKILL.md`

- [ ] **Step 1: 4.2 隐式校验表追加七行**

Edit：
- old: `| 前置空指针检查 | \`if (ptr == NULL) return -EINVAL;\` 在同一基本块内的后续使用 | 已检查的指针在同一作用域内安全使用 |`
- new:
```
| 前置空指针检查 | `if (ptr == NULL) return -EINVAL;` 在同一基本块内的后续使用 | 已检查的指针在同一作用域内安全使用 |
| .at() 访问 | `v.at(idx)` | 越界抛 out_of_range，阻断越界读写的发生；除非捕获后仍以原值使用，否则视为已校验 |
| 异常拒绝分支 | `try{...}catch(std::out_of_range&){return;}` | catch 内拒绝使用→校验成立；catch 内继续使用污点→按未校验复核 |
| 范围钳制 | `idx = std::clamp(idx, 0, MAX-1)` | 显式限制取值范围 |
| size() 比较 | `if (idx < v.size()) v[idx]` | 上界校验；须核查符号性/宽度（负数与无符号比较陷阱） |
| dynamic_cast + 判空 | `if (D* d = dynamic_cast<D*>(base))` | 类型校验成立→类型混淆不成立；失败分支未处理时不构成校验 |
| 类不变量校验 | 构造/Setter 中校验成员 | 仅在成员此后不被污点改写时成立；成员可被外部直接改写时无效 |
| 断言有效性（C++） | `assert(idx < MAX)` | 仅当可确认 NDEBUG 未定义（源码宏或 macro.json）时视为校验；无法排除 NDEBUG 时不计为有效校验 |
```

- [ ] **Step 2: 4.2 末尾追加补充复核原则**

Edit：
- old: `若发现 checker 遗漏了有效校验，该漏洞按误报处理。`
- new:
```
若发现 checker 遗漏了有效校验，该漏洞按误报处理。

**补充复核原则（C/C++ 通用）：**

- **复制语义**：隐式/默认整体复制时全部成员污点随复制传递；类自定义拷贝构造/赋值按实现逐字段判定，不得默认"整体复制=全部成员污点"。
- **override 独立**：基类方法内的校验不代表派生 override 内的校验，每个 override 独立判定。
- **引用别名**：经引用写入影响调用方对象；校验作用于副本不覆盖原对象。
```

- [ ] **Step 3: 验证并提交**

Run: `grep -n "\.at() 访问\|断言有效性（C++）\|补充复核原则\|override 独立" taint-path-cleaner/SKILL.md`
Expected：各命中一次。

```bash
git add taint-path-cleaner/SKILL.md
git commit -m "feat: add C++ implicit-validation review rules to cleaner"
```

---

### Task 7: 4.3 安全影响（C++ 明线）与 7.1/7.2 自检

**Files:**
- Modify: `taint-path-cleaner/SKILL.md`

- [ ] **Step 1: 4.3 插入 C++ 影响判定补充**

Edit：
- old:
```
     - 简言之：对于安全函数 sink，需 **source len 无校验 且 destSize 不可信**
       两个条件同时满足，才构成真实安全影响。这是 checker 常见误报模式之一。
2. 若漏洞需要特定条件才能触发，评估该条件在真实场景中是否可能满足。
```
- new:
```
     - 简言之：对于安全函数 sink，需 **source len 无校验 且 destSize 不可信**
       两个条件同时满足，才构成真实安全影响。这是 checker 常见误报模式之一。

**C++ 影响判定补充：**

- **vtable 劫持明线**：仅当对象内存/vptr 受污点数据控制（如对象位于共享内存/DMA 缓冲区且内容为污点）才构成任意代码执行；仅数据成员为污点、对象存储不受控时，虚调用本身不构成 vtable 劫持。
- **安全访问语义**：`.at()` 与带容量校验的封装访问函数可消除对应越界影响；`operator[]`、`std::copy_n`/`fill_n` 的污点长度不自动安全。
- **Annex K `_s` 安全函数**：上表判据对 C++ 调用同样适用。

2. 若漏洞需要特定条件才能触发，评估该条件在真实场景中是否可能满足。
```

- [ ] **Step 2: 7.1 思维陷阱表追加六行**

Edit：
- old: `| "sink 是 memcpy_s，source len 来自污点，有越界漏洞" | 检查 destSize 来源。若 destSize 为常量或可信值，安全函数自防护已消除越界风险，判误报 |`
- new:
```
| "sink 是 memcpy_s，source len 来自污点，有越界漏洞" | 检查 destSize 来源。若 destSize 为常量或可信值，安全函数自防护已消除越界风险，判误报 |
| "vector[]/string[] 会做边界检查" | `operator[]` 不检查，只有 `.at()` 抛异常；按 4.2 区分 |
| "基类已校验，所以该 override 也安全" | 每个 override 独立判定，基类校验不覆盖派生实现 |
| "引用传参不会污染调用方对象" | 引用是别名，经引用写入影响源对象 |
| "虚调用就是 vtable 劫持" | 需对象存储/vptr 受污点控制；仅数据成员污点不成立（见 4.3 明线） |
| "assert 一定生效" | C++ 的 assert 在 NDEBUG 下被移除；可确认 NDEBUG 未定义时才视为校验 |
| "重载同名是同一函数" | 按实参签名与 file+行号区分 |
```

- [ ] **Step 3: 7.2 边缘情况表追加四行**

Edit：
- old: `| 输出目录创建失败 | 尝试在当前目录下创建 .ethunter_out/taint-path-cleaner/ |`
- new:
```
| 输出目录创建失败 | 尝试在当前目录下创建 .ethunter_out/taint-path-cleaner/ |
| 报告中函数为限定名但源码仅找到声明 | 全项目搜索定义；找不到按"源码缺失无法验证"处理 |
| 虚调用 override 集合为空（外部库无源码） | 路径不可确认，按误报处理，理由中注明搜索范围 |
| 重载候选无法唯一确定 | 枚举候选逐一核对调用关系；仍无法确认按误报处理 |
| 报告代码围栏语言标记为 cpp | 正常解析，不影响判定 |
```

- [ ] **Step 4: 全文一致性检查**

Run:
```bash
grep -n "taint_path_walker\|taint-path-walker\|上游工具" taint-path-cleaner/SKILL.md; true
grep -n "适配\|C++ 支持\|新增\|升级" taint-path-cleaner/SKILL.md; true
grep -n "C语言\|嵌入式C代码" taint-path-cleaner/SKILL.md; true
grep -n "taint-path-checker\|callchainID" taint-path-cleaner/SKILL.md; true
```
Expected：四条均无输出（"升级"若在排除清单"无安全升级的信息泄露"中命中则认可）。

- [ ] **Step 5: 提交**

```bash
git add taint-path-cleaner/SKILL.md
git commit -m "feat: add C++ impact and self-check rules to cleaner"
```

---

### Task 8: GREEN 重跑 cpp_cleaner 并核对，入库预期结果

**Files:**
- 产出: `{仓库根}/.ethunter_out/taint-path-cleaner/{Vulns,FPs}/`
- Create（入库）: `test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/Vulns/TAINT-9954720c.md`、`Vulns/TAINT-dd5f4200.md`、`FPs/TAINT-266bed18.md`、`FPs/TAINT-0691a832.md`、`FPs/TAINT-bc5f6a34.md`

- [ ] **Step 1: 删除旧输出（预查重）**

Run: `rm -rf .ethunter_out/taint-path-cleaner`

- [ ] **Step 2: 按修改后 SKILL.md 语义执行去误报复核**

处理 `test_fixtures/cpp_cleaner/cppclean01_result.md`（project_dir=仓库根），逐漏洞独立复核并按 skill 要求写入仓库根输出目录。

- [ ] **Step 3: 核对判定硬指标**

Run:
```bash
echo "Vulns:"; ls .ethunter_out/taint-path-cleaner/Vulns
echo "FPs:"; ls .ethunter_out/taint-path-cleaner/FPs
grep -l "判定结果**：正报\|判定结果：正报" .ethunter_out/taint-path-cleaner/Vulns/*.md
grep -l "判定结果**：误报\|判定结果：误报" .ethunter_out/taint-path-cleaner/FPs/*.md
```
逐项核对：

1. `Vulns/` 恰含 `TAINT-9954720c.md`、`TAINT-dd5f4200.md`（2 个正报）。
2. `FPs/` 恰含 `TAINT-266bed18.md`、`TAINT-0691a832.md`、`TAINT-bc5f6a34.md`（3 个误报）。
3. 误报原因分别成立：
   - `TAINT-266bed18`：`vec.at(idx)` 有边界检查（抛出 out_of_range），不构成越界；
   - `TAINT-0691a832`：`SpiBus::transfer` 已有 `if (len > BUF_SIZE) return;` 校验；
   - `TAINT-bc5f6a34`：局部具体对象、非虚分发且对象存储不受污点控制，不构成 vtable 劫持。
4. 正报文件包含原始报告内容 + "去误报分析结论"（判定结果：正报）。
5. 无第四类输出文件；无遗漏 ID。

**任一指标不符，进入 debugging：定位是规则文案问题还是执行问题，修复后从 Step 1 重跑；不得为凑预期伪造输出。**

- [ ] **Step 4: 复制预期结果到夹具目录并入库**

```bash
mkdir -p test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/Vulns \
         test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/FPs
cp .ethunter_out/taint-path-cleaner/Vulns/*.md test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/Vulns/
cp .ethunter_out/taint-path-cleaner/FPs/*.md test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/FPs/
git add -f test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/Vulns/TAINT-9954720c.md \
           test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/Vulns/TAINT-dd5f4200.md \
           test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/FPs/TAINT-266bed18.md \
           test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/FPs/TAINT-0691a832.md \
           test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/FPs/TAINT-bc5f6a34.md
git commit -m "test: add expected results for cpp_cleaner fixture"
```

---

### Task 9: C 报告回归

**Files:**
- 回归比对: `/tmp/cleaner_c_baseline/`（Task 2 保存）

- [ ] **Step 1: 删除仓库根旧输出并重跑 C 报告**

Run: `rm -rf .ethunter_out/taint-path-cleaner`
按修改后 SKILL.md 语义处理 `test_fixtures/tree_test/.ethunter_out/taint-tree-checker/ef4ebf80_result.md`（project root）。

- [ ] **Step 2: 比对判定集合与基线一致**

Run:
```bash
echo "new Vulns:"; ls .ethunter_out/taint-path-cleaner/Vulns 2>/dev/null
echo "base Vulns:"; ls /tmp/cleaner_c_baseline/Vulns 2>/dev/null
echo "new FPs:"; ls .ethunter_out/taint-path-cleaner/FPs 2>/dev/null
echo "base FPs:"; ls /tmp/cleaner_c_baseline/FPs 2>/dev/null
diff <(ls .ethunter_out/taint-path-cleaner/Vulns 2>/dev/null | sort) <(ls /tmp/cleaner_c_baseline/Vulns 2>/dev/null | sort) && echo VULNS_SET_IDENTICAL
diff <(ls .ethunter_out/taint-path-cleaner/FPs 2>/dev/null | sort) <(ls /tmp/cleaner_c_baseline/FPs 2>/dev/null | sort) && echo FPS_SET_IDENTICAL
```
Expected：`VULNS_SET_IDENTICAL` 与 `FPS_SET_IDENTICAL`（两个 ID 的判定与基线一致）。若判定变化，进入 debugging：确认是规则文案引起的行为变化（需修正并重跑 C++ 夹具与 C 回归）还是执行波动，**不得修改基线或夹具预期来迁就结果**。

- [ ] **Step 3: 清理仓库根产物**

Run: `rm -rf .ethunter_out/taint-path-cleaner && git status --short`
Expected：仅剩未跟踪的 `rr1.txt`、`rr2.txt`。

---

### Task 10: 收尾自检

- [ ] **Step 1: 全文约束与输入范围复查**

Run:
```bash
grep -n "taint_path_walker\|taint-path-walker\|上游工具" taint-path-cleaner/SKILL.md; true
grep -n "适配\|C++ 支持\|新增" taint-path-cleaner/SKILL.md; true
grep -n "C语言\|嵌入式C代码" taint-path-cleaner/SKILL.md; true
grep -n "taint-path-checker\|callchainID" taint-path-cleaner/SKILL.md; true
grep -n "taint-tree-checker\|TreeID" taint-path-cleaner/SKILL.md
git log --oneline -8
git status --short
```
Expected：前四条无输出；第五条命中 description/角色/2.1/2.2；提交历史包含本计划 7 个提交（1 夹具 + 5 SKILL.md + 1 预期结果；基线/回归无提交）；工作区干净（除 rr1.txt/rr2.txt）。

- [ ] **Step 2: 夹具输出契约抽查**

Run:
```bash
grep -n "去误报分析结论\|判定结果" test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/Vulns/*.md
grep -n "判定结果\|误报原因" test_fixtures/cpp_cleaner/.ethunter_out/taint-path-cleaner/FPs/*.md
```
Expected：正报文件含"去误报分析结论"与"判定结果：正报"，且保留原始漏洞字段表；误报文件含"判定结果：误报"与"误报原因"。

- [ ] **Step 3: 完成**

计划结束。产出：SKILL.md C++ 复核能力与 tree-checker 输入（5 次提交）、cpp_cleaner 夹具（1 次提交）、预期输出（1 次提交）、C 回归通过（无提交）。不 push，等待用户指示后再推 `origin dev`。
