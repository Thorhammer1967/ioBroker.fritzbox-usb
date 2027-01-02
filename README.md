# ioBroker.fritzbox-usb

Exposes a USB device connected to the **FRITZ!Box USB remote port** (AURA protocol) as a **local TCP port**.
This allows e.g. Zigbee2MQTT, Z-Wave JS UI or deCONZ to use a Zigbee/Z-Wave stick that is plugged directly into the FRITZ!Box.

Manufacturer: [AVM FRITZ!Box](https://avm.de/produkte/fritzbox/) — USB remote port (AURA). Based on [novag/ha-fritzbox-usb-bridge](https://github.com/novag/ha-fritzbox-usb-bridge) (MIT License, Copyright 2026 Hendrik / novag).

## Requirements

1. FRITZ!Box reachable (IP in "FRITZ!Box IP address")
2. In the FRITZ!Box menu: **Home Network → USB Devices → USB Remote Port** enable it and share the device under **"Other (e.g. scanner)"**
3. FRITZ!Box user with FRITZ!Box rights (username + password)

## Configuration

| Field | Meaning |
|---|---|
| FRITZ!Box IP | e.g. `192.168.178.1` |
| Username / Password | FRITZ!Box user with USB remote port permission |
| Test login | checks the login without changing anything (instance must be running) |
| USB device | search the devices offered by the box; empty = use the ID fields |
| Vendor-ID / Product-ID (hex) | e.g. `10c4` / `ea60` (Sonoff Zigbee 3.0) — read from device manager or `lsusb` |
| Serial number | optional, empty = first matching device |
| Local TCP port | e.g. `9100` → in Zigbee2MQTT: `tcp://<iobroker-ip>:9100` |
| Listen address | `0.0.0.0` = whole network. The TCP port has **no password**: anyone who can reach it can use the stick. Use a single address or `127.0.0.1` if possible |
| Baud rate | usually `115200` |
| Take over device after (s) | take over a device held by another client after this many seconds; `0` = never (default) |
| Min. interval between auto-restarts (s) | shortest pause between two auto-recovery restarts, 10–3600, default `60` |

**Auto-recovery:** if the box stops answering or the device stays bound, the adapter switches the **USB remote port off and on again** through the FRITZ!Box web interface. This affects the whole box: other devices and clients using the USB remote port (e.g. printers or storage) are disconnected for a moment. A port you have switched off yourself stays off.

## Supported USB devices
- CP210x (e.g. many Zigbee and Thread sticks, `10c4:ea60`)
- CDC ACM devices such as ESP32-C6 or nRF52840
- FTDI (e.g. FT232R) and CH340/CH341 adapters

**Testing status:** CP210x has been tested with real hardware (FRITZ!Box, CP210x Thread radio, OpenThread Border Router) in a short functional test, not yet in long-term operation. CDC ACM, FTDI and CH340 have **only been tested against the simulated FRITZ!Box** of [novag/ha-fritzbox-usb-bridge](https://github.com/novag/ha-fritzbox-usb-bridge). Feedback is welcome.

## Usage in Zigbee2MQTT

```yaml
serial:
  port: tcp://192.168.178.66:9100
```

## Changelog
### **WORK IN PROGRESS**
- Corrected the German release notes of version 0.4.3

### 0.4.3 (2027-01-02)
- Renamed variables flagged by the repository checker as custom wait function
- The device is no longer connected after the adapter has been stopped
- No restart is counted or logged while the USB remote port is switched off
- A busy local TCP port is reported in `info.status` and retried
- Vendor and product ID are accepted with `0x` prefix and spaces
- A rejected login is retried only every 15 minutes, to avoid the FRITZ!Box login block
- Removed an unneeded password decryption
- README: missing settings and auto-recovery described, corrected translated news

### 0.4.2 (2026-12-31)
- Fixed an endless request loop with a wrong password, the login test now always answers
- A refused ConnectDevice is retried instead of being taken as success
- The adapter gets enough time to release the device and re-enable the USB remote port when it stops
- Fixed received and sent byte counters suppressing each other
- Invalid port and restart interval values are corrected
- Fixed the README link and texts

### 0.4.1 (2026-12-30)
- Fixed CP210x sticks not working, wrong endpoint detection, crash and failing reconnect after a dropped connection
- Added FTDI and CH340/CH341 support (tested in the simulation only)
- Security: the password hash is no longer written to the log (versions up to 0.4.0 did)
- Fixed the release timeout when the adapter stops
- The device is released cleanly when the adapter stops or the setup fails
- Device search and login test in the settings, configurable listen address
- 64 queued read requests, detection of stalled writes and dead TCP clients
- Auto-recovery leaves a USB remote port switched off by the user alone and waits until the device is free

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

Copyright (c) 2026-2027 Thorhammer1967 <junk-alles@t-online.de>

See [LICENSE](LICENSE). Protocol implementation based on novag/ha-fritzbox-usb-bridge.
