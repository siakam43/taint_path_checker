# 污点树分析报告

- **调用树ID**：cpp01
- **分析时间**：2026-12-02 10:20:00
- **结论**：发现 5 个安全漏洞

## 分析情况

调用树共含 5 条链（入口函数 `cpp_entry`，参数 `sel`、`idx`、`len` 均为外部输入）。各链覆盖结论：

- **链1（cpp_entry → SpiBus::transfer）**：已纳入数据流追踪。`len` 在 `if (len > BUF_SIZE) return;` 校验后净化，循环写入安全。
- **链2（cpp_entry → UartBus::transfer）**：已纳入数据流追踪。`len` 无校验直接控制循环上界，到达危险使用点。
- **链3（cpp_entry → Sensor::process）**：已纳入数据流追踪。`idx` 无校验直接作数组下标，到达危险使用点。
- **链4（cpp_entry → Sensor::run）**：已纳入数据流追踪。`idx` 经对象成员 `m_idx` 传入，函数内读取成员时无校验，到达危险使用点。
- **链5（cpp_entry → bump_ref）**：已纳入数据流追踪。`idx` 经引用形参传入，函数内无校验，到达危险使用点。

入口函数内 `vec.at(idx)` 已有边界检查（越界抛出异常），不构成漏洞；`vec[idx]` 无校验，构成漏洞（见漏洞5）。

**调用树修复情况**：未修复（输入树已覆盖全部污点传播调用关系）。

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

入口 `cpp_entry(sel, idx, len)` 的参数 `len` 为污点。`case 1` 分支将污点 `len` 传入 `UartBus::transfer`；该函数内 `for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];` 直接以污点 `len` 作为循环上界，全程无上界校验，`len` 大于 `BUF_SIZE` 时越界写 `g_buf`。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:57  cpp_entry()
[2]   :61             UartBus::transfer()  ← 触发点
```

#### 关键代码片段

```c
/* test_fixtures/cpp_tree_test/test.cpp:34  len 污点进入 */
void UartBus::transfer(const uint8_t *data, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];  /* ← 危险点：len 无校验 */
}
```

#### 修复建议

在循环前增加上界校验：`if (len > BUF_SIZE) return;`。

### 漏洞 TAINT-72bdbdf8

| 字段 | 内容 |
|------|------|
| **漏洞ID** | TAINT-72bdbdf8 |
| **类型** | Buffer Overflow（OOB Write） |
| **所在文件** | test_fixtures/cpp_tree_test/test.cpp |
| **所在函数** | Sensor::process |
| **关键行号** | 46 |
| **是否链外** | 否 |

#### 漏洞描述

外部输入 `idx` 未经校验直接作为全局缓冲区 `g_buf` 的下标写入，造成越界写。

#### 漏洞原理

入口 `case 2` 将污点 `idx` 传入 `Sensor::process(uint32_t idx)`；函数内 `g_buf[idx] = 0xEE;` 在无任何边界校验的情况下以污点作下标。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:57  cpp_entry()
[2]   :62             Sensor::process()  ← 触发点
```

#### 关键代码片段

```c
/* test_fixtures/cpp_tree_test/test.cpp:45 */
void Sensor::process(uint32_t idx) {
    g_buf[idx] = 0xEE;  /* ← 危险点：idx 无校验 */
}
```

#### 修复建议

写入前校验 `if (idx >= BUF_SIZE) return;`。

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

污点 `idx` 先写入对象成员 `m_idx`，成员函数 `run()` 读取该成员时未校验即作全局缓冲区下标，造成越界写。

#### 漏洞原理

入口 `case 3` 执行 `Sensor s; s.m_idx = idx; s.run();`：污点写入成员 `m_idx` 后，`run()` 内 `g_buf[m_idx] = 0xAA;` 直接以污点成员作下标，无任何校验。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:57  cpp_entry()
[2]   :63             Sensor::run()  ← 触发点
```

#### 关键代码片段

```c
/* test_fixtures/cpp_tree_test/test.cpp:49 */
void Sensor::run() {
    g_buf[m_idx] = 0xAA;  /* ← 危险点：m_idx 为污点成员，无校验 */
}
```

#### 修复建议

在 `run()` 内对 `m_idx` 做上界校验，或在入口赋值前校验 `idx`。

### 漏洞 TAINT-bacf4271

| 字段 | 内容 |
|------|------|
| **漏洞ID** | TAINT-bacf4271 |
| **类型** | Buffer Overflow（OOB Write） |
| **所在文件** | test_fixtures/cpp_tree_test/test.cpp |
| **所在函数** | bump_ref |
| **关键行号** | 54 |
| **是否链外** | 否 |

#### 漏洞描述

污点 `idx` 经引用形参传入 `bump_ref`，函数内未经校验即作全局缓冲区下标，造成越界写。

#### 漏洞原理

入口 `case 4` 调用 `bump_ref(idx)`，形参 `uint32_t &v` 与实参 `idx` 为同一对象；函数内 `g_buf[v] = 0xBB;` 直接以污点作下标，无任何校验。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:57  cpp_entry()
[2]   :64             bump_ref()  ← 触发点
```

#### 关键代码片段

```c
/* test_fixtures/cpp_tree_test/test.cpp:53 */
static void bump_ref(uint32_t &v) {
    g_buf[v] = 0xBB;  /* ← 危险点：v 为污点引用，无校验 */
}
```

#### 修复建议

写入前校验 `if (v >= BUF_SIZE) return;`。

### 漏洞 TAINT-753dbb61

| 字段 | 内容 |
|------|------|
| **漏洞ID** | TAINT-753dbb61 |
| **类型** | Buffer Overflow（OOB Write） |
| **所在文件** | test_fixtures/cpp_tree_test/test.cpp |
| **所在函数** | cpp_entry |
| **关键行号** | 66 |
| **是否链外** | 否 |

#### 漏洞描述

外部输入 `idx` 未经校验直接作为 `std::vector` 的 `operator[]` 下标写入，`operator[]` 不做边界检查，造成越界写。

#### 漏洞原理

入口函数 `case 6` 执行 `vec[idx] = 0xCC;`：`vec` 容量为 64，污点 `idx` 直接作下标，无任何校验（同函数 `case 5` 的 `vec.at(idx)` 因 `at()` 抛异常而安全，但该检查不覆盖本分支）。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_tree_test/test.cpp:66  cpp_entry()  ← 触发点
```

#### 关键代码片段

```c
/* test_fixtures/cpp_tree_test/test.cpp:64-66 */
    case 4: { bump_ref(idx); break; }
    case 5: { vec.at(idx) = 0xDD; break; }                 /* at() 已校验 */
    case 6: { vec[idx] = 0xCC; break; }                    /* ← 危险点：operator[] 不检查边界 */
```

#### 修复建议

使用 `vec.at(idx)` 或在下标前校验 `if (idx >= vec.size()) return;`。
