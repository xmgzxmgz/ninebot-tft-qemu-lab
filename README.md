# ninebot-tft-qemu-lab

九号 TFT 仪表（BES2003，mios-tft v1.6.4）QEMU 模拟实验环境。

## 内容

- `flash0.bin` / `flash1.bin`：16 MiB NOR 镜像（flash0 = mios-tft v1.6.4 四分区；flash1 = ROMFS 预览字库卷 + 校准字）
- `vcu_sim.py`：串口 2 上的 VCU/车辆总线应答模拟（0x84 握手 → 0x25 上电 → 0xfd 订阅 → 0xfe 位打包发布；/tmp/vcu_keys 可注入按键）
- `wifi_probe.py`：wifi-chardev 抓包工具
- `wifi_station.py`：Wi-Fi station 模型（open auth + assoc + WPA2 4 次握手 HMAC-SHA1-128 MIC + type3 link up；内含最小主机协议栈：ARP/IPv4/UDP，绑定 127.0.0.1:4700 与 QEMU socket netdev 4701 对接）
- `ctl_peek.py`：通过 ctl-chardev 读 guest 物理内存（`peek`）
- `run_cast_test.sh` / `start_bg.sh` / `keytest.py` / `keybrute.py` / `explore2.sh`：一键启动/测试脚本

## 运行前提

- QEMU：`Margele/qemu` bes2003-tft 分支编译的 `qemu-system-arm`
- 字库：`huajiaoshu520/Ninebotqemu-iOS` 的 `Font/make-font.py` 生成 Preview.ttf / Digits.ttf 后构造 flash1（见 flash1.bin 已内置）
- 启动命令见 `run_cast_test.sh`

## 已打通

1. mios-tft v1.6.4 在 QEMU 启动，854×480 LVGL 界面正常渲染
2. 仪表 Wi-Fi P2P GO（DIRECT-09hJbMvtw / 68379520）启动
3. WPA2-PSK 四次握手成功（authorized=1）
4. 数据面双向：ARP / UDP；A7 16869 MTH1 hello 有应答；向 5012/5013 可送达 AP

## 未完成

投屏导航模式只能由九号出行 App 经 BLE 发起（UI 文案「请在九号出行App内发起仪表投屏导航」），
需要进一步模拟 BLE 对端（HCI + GATT + Encryption2 + 投屏指令）才能让 A7 进入投屏会话。
