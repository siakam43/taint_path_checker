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

## 去误报分析结论

**判定结果**：正报

**判定依据**：入口 cpp_entry → Sensor::run 可达，污点经对象成员 m_idx 进入该成员函数（this 所指对象保持污点状态）；g_buf[m_idx] 前无校验；越界写影响成立。
