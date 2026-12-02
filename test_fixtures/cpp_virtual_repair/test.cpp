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
