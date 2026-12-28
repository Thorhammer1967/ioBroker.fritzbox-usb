# ioBroker.fritzbox-usb

Exposes a USB device connected to the **FRITZ!Box USB remote port** (AURA protocol) as a **local TCP port**.
This allows e.g. Zigbee2MQTT, Z-Wave JS UI or deCONZ to use a Zigbee/Z-Wave stick that is plugged directly into the FRITZ!Box.

Manufacturer: [AVM FRITZ!Box](https://avm.de/produkte/fritzbox/) — USB remote port (AURA). Based on [novag/ha-fritzbox-usb-bridge](https://github.com/novag/ha-fritzbox-usb-bridge) (MIT License, Copyright 2026 Hendrik / novag).

## Requirements

1. FRITZ!Box reachable (IP in "FRITZ!Box IP address")
2. In the FRITZ!Box menu: **Home Network → USB Devices → USB Remote Port** enable it and share the device under **"Other (e.g. scanner)"**
3. ioBroker user with FRITZ!Box rights (username + password)

## Configuration

| Field | Meaning |
|---|---|
| FRITZ!Box IP | e.g. `192.168.178.1` |
| Username / Password | FRITZ!Box user with USB remote port permission |
| Vendor-ID / Product-ID (hex) | e.g. `10c4` / `ea60` (Sonoff Zigbee 3.0) — read from device manager or `lsusb` |
| Serial number | optional, empty = first matching device |
| Local TCP port | e.g. `9100` → in Zigbee2MQTT: `tcp://<iobroker-ip>:9100` |
| Baud rate | usually `115200` |

## Supported USB devices
- CP210x (e.g. many Zigbee and Thread sticks, `10c4:ea60`)
- CDC ACM devices such as ESP32-C6 or nRF52840

FTDI and CH34x adapters are not supported yet.

Tested against the simulated FRITZ!Box from [novag/ha-fritzbox-usb-bridge](https://github.com/novag/ha-fritzbox-usb-bridge); not yet verified with every stick on real hardware.

## Usage in Zigbee2MQTT

```yaml
serial:
  port: tcp://192.168.178.66:9100
```

## Changelog

### **WORK IN PROGRESS**
- Fixed CP210x sticks not working, wrong endpoint detection, crash and failing reconnect after a dropped connection
- FTDI and CH34x adapters are now rejected with a clear message
- The device is released cleanly when the adapter stops

### 0.4.0
- Repository checker fixes: i18n translations (11 languages), full MIT license, GitHub test-and-release workflow, package.json schema compliance, jsonConfig panel structure, `node:` requires, `this.setTimeout`/`this.setInterval`

### 0.3.0
- ioBroker review compliance: English log/status texts, i18n admin labels, connectionType=local, node>=22, registerUsedResource for TCP port, English README

### 0.2.2
- npm publish retry (staging conflict resolved)

### 0.2.1
- npm publish retry (staging conflict resolved)

### 0.2.0
- Auto-recovery via FRITZ!Box web API (AURA toggle), encrypted native password, ConnectDevice retry with backoff, SOAP fault handling, TCP 9100 listener (9000 is ioBroker-internal), restart counter

## License

MIT License

Copyright (c) 2026 Thorhammer1967 <junk-alles@t-online.de>

See [LICENSE](LICENSE). Protocol implementation based on novag/ha-fritzbox-usb-bridge.
