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
