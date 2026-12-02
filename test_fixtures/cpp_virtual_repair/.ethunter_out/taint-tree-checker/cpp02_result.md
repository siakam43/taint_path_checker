# 污点树分析报告

- **调用树ID**：cpp02
- **分析时间**：2026-12-02 10:40:00
- **结论**：发现 1 个安全漏洞

## 分析情况

调用树共含 1 条链（入口函数 `bus_driver`，参数 `len` 为外部输入），原输入树在入口函数处无后继节点。分析中确认入口函数通过全局对象指针 `g_bus` 发起虚调用 `g_bus->transfer(g_buf, len)`；`g_bus` 的动态类型不可静态确定（由 `init_bus` 中的赋值点 `&spi`（SpiBus）与 `&uart`（UartBus）决定），按虚分发规则枚举该虚函数的全部 override 与基类默认实现，共 3 个目标并补充链路：

- **目标 BusBase::transfer（基类默认实现）**：接收污点 `len`，经 `if (len > BUF_SIZE) return;` 校验后净化，不再继续传播。
- **目标 SpiBus::transfer（override）**：接收污点 `len`，经 `if (len > BUF_SIZE) return;` 校验后净化，不再继续传播。
- **目标 UartBus::transfer（override）**：接收污点 `len`，无校验直接控制循环上界，到达危险使用点。

`g_bus` 本身非污点（仅承载静态对象地址），本漏洞的污点仅为 `len`；未将虚调用本身判定为污点指针解引用。

**调用树修复情况**：补充链3条（bus_driver → BusBase::transfer、bus_driver → SpiBus::transfer、bus_driver → UartBus::transfer），已写入 `cpp02_tree_fixed.json`。

## 漏洞列表

### 漏洞 TAINT-769fcda0

| 字段 | 内容 |
|------|------|
| **漏洞ID** | TAINT-769fcda0 |
| **类型** | Buffer Overflow（OOB Write） |
| **所在文件** | test_fixtures/cpp_virtual_repair/test.cpp |
| **所在函数** | UartBus::transfer |
| **关键行号** | 34 |
| **是否链外** | 否 |

#### 漏洞描述

外部输入 `len` 未经校验即作为循环上界写入全局缓冲区 `g_buf`（大小 64），可造成全局缓冲区越界写。

#### 漏洞原理

入口 `bus_driver(len)` 将污点 `len` 经全局对象指针 `g_bus` 的虚调用传入 `UartBus::transfer`（动态类型为 UartBus 时命中的 override）；该函数内 `for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];` 直接以污点 `len` 作为循环上界，全程无上界校验。同一分发点的 BusBase::transfer 与 SpiBus::transfer 均有 `len > BUF_SIZE` 校验，但该 override 的校验缺失独立成立。

#### 攻击路径

```
攻击路径：

[1] test_fixtures/cpp_virtual_repair/test.cpp:45  bus_driver()
[2]   :46             g_bus->transfer() → UartBus::transfer()  ← 触发点
```

#### 关键代码片段

```cpp
/* test_fixtures/cpp_virtual_repair/test.cpp:33  len 污点进入 */
void UartBus::transfer(const uint8_t *data, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) g_buf[i] = data[i];  /* ← 危险点：len 无校验 */
}
```

#### 修复建议

在循环前增加上界校验：`if (len > BUF_SIZE) return;`（与 BusBase/SpiBus 的实现一致）。
