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
