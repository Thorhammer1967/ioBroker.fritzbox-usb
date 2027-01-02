/**
 * ioBroker.fritzbox-usb — FRITZ!Box USB-Fernanschluss (AURA) als lokaler TCP-Port.
 * Basierend auf novag/ha-fritzbox-usb-bridge (MIT License, Copyright 2026 Hendrik (novag)).
 */
'use strict';

const utils = require('@iobroker/adapter-core');
const net = require('node:net');
const crypto = require('node:crypto');
const http = require('node:http');
const AURA_PORT = 2066;
const T_HELLO = 0x0300,
    T_CONTROL = 0x0401,
    T_BULK_OUT = 0x0402,
    T_BULK_IN = 0x0403;
const T_EP_RESET = 0x0406,
    T_EP_ABORT = 0x0407,
    T_SET_CONFIG = 0x0305;
const REPLY = 0x8000,
    NO_TAG = 0xffff;
const ST_OK = 0,
    ST_MORE = 1,
    ST_CANCELLED = 0x12;
// bulk IN errors tolerated within the window before the session is dropped
const IN_ERR_WINDOW = 10000,
    IN_ERR_MAX = 20;
// CP210x vendor requests (Silicon Labs AN571)
const CP_IFC_ENABLE = 0x00,
    CP_SET_LINE_CTL = 0x03,
    CP_SET_MHS = 0x07,
    CP_SET_FLOW = 0x13,
    CP_GET_FLOW = 0x14,
    CP_SET_BAUDRATE = 0x1e;
const VID_SILABS = 0x10c4,
    VID_FTDI = 0x0403,
    VID_WCH = 0x1a86,
    VID_ESPRESSIF = 0x303a;
const MAX_BULK_IN = 4096;
// retry pauses: busy local TCP port, and a rejected login (the box blocks logins after repeated failures)
const LISTEN_RETRY = 30000,
    LOGIN_RETRY = 15 * 60000;
const LOGIN_ERROR = /login rejected|no digest challenge|Web login failed/;
// queued bulk IN requests; the box drops serial bytes when the queue runs dry (novag --depth)
const IN_DEPTH = 64;
const OUT_TIMEOUT = 10000;
const TAG_SETUP = 0xf000,
    TAG_HEALTH = 0xe000,
    TAG_CTRL = 0xd000;
const TAG_IN_BASE = 0x4000,
    TAG_IN_SPAN = 0x4000,
    TAG_OUT_SPAN = 0x3fff;

// ---- FRITZ!Box Web-Login (login_sid.lua v2, PBKDF2) + generic/aura API ----
// wird fuer Auto-Recovery genutzt: USB-Fernanschluss kurz aus/an schalten,
// damit ein haengendes Geraet von der Box freigegeben wird (novag fritz_web.py).
function httpReq(opts, body) {
    return new Promise((resolve, reject) => {
        const req = http.request(opts, res => {
            let data = '';
            res.on('data', c => (data += c));
            res.on('error', reject);
            res.on('end', () => resolve({ status: res.statusCode, body: data }));
        });
        req.on('error', reject);
        req.setTimeout(15000, () => req.destroy(new Error('HTTP timeout')));
        req.end(body);
    });
}
class FritzWeb {
    constructor(box, user, password) {
        this.base = `http://${box}`;
        this.user = user;
        this.password = password;
        this.sid = null;
    }
    async login() {
        const r1 = await httpReq({ host: this.base.split('//')[1], path: '/login_sid.lua?version=2', method: 'GET' });
        const m = /<Challenge>([^<]+)<\/Challenge>/.exec(r1.body);
        if (!m || !m[1].startsWith('2$')) {
            throw new Error('Box does not offer PBKDF2 login (version 2)');
        }
        const [, iter1, salt1, iter2, salt2] = m[1].split('$');
        const h1 = crypto.pbkdf2Sync(this.password, Buffer.from(salt1, 'hex'), parseInt(iter1, 10), 32, 'sha256');
        const h2 = crypto.pbkdf2Sync(h1, Buffer.from(salt2, 'hex'), parseInt(iter2, 10), 32, 'sha256');
        const body = `username=${encodeURIComponent(this.user)}&response=${encodeURIComponent(`${salt2}$${h2.toString('hex')}`)}`;
        const r2 = await httpReq(
            {
                host: this.base.split('//')[1],
                path: '/login_sid.lua?version=2',
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            },
            body,
        );
        const sid = /<SID>([0-9a-f]+)<\/SID>/.exec(r2.body);
        if (!sid || /^0+$/.test(sid[1])) {
            const bt = /<BlockTime>(\d+)<\/BlockTime>/.exec(r2.body);
            throw new Error(`Web login failed (block time ${bt ? bt[1] : '?'} s)`);
        }
        this.sid = sid[1];
    }
    async api(method, resource, payload) {
        if (!this.sid) {
            await this.login();
        }
        const host = this.base.split('//')[1];
        const r = await httpReq(
            {
                host,
                path: `/api/v0/${resource}`,
                method,
                headers: { AUTHORIZATION: `AVM-SID ${this.sid}`, 'Content-Type': 'application/json' },
            },
            payload ? JSON.stringify(payload) : undefined,
        );
        if (r.status >= 400) {
            throw new Error(`api ${method} ${resource}: HTTP ${r.status} ${r.body.slice(0, 120)}`);
        }
        return r.body ? JSON.parse(r.body) : {};
    }
    async getAura() {
        return this.api('GET', 'generic/aura');
    }
    async setAura(fields) {
        return this.api('PUT', 'generic/aura', fields);
    }
    async logout() {
        if (!this.sid) {
            return;
        }
        try {
            await httpReq({
                host: this.base.split('//')[1],
                path: `/login_sid.lua?version=2&logout=1&sid=${this.sid}`,
                method: 'GET',
            });
        } catch {
            // ignore
        }
        this.sid = null;
    }
}

function msg(mtype, tag = NO_TAG, status = 0, body = Buffer.alloc(0)) {
    const hdr = Buffer.alloc(8);
    hdr.writeUInt16LE(8 + body.length, 0);
    hdr.writeUInt16LE(mtype, 2);
    hdr.writeUInt16LE(tag, 4);
    hdr.writeUInt16LE(status, 6);
    return Buffer.concat([hdr, body]);
}
function hello() {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(0x0101, 0);
    return msg(T_HELLO, NO_TAG, 0, b);
}
function control(tag, bm, breq, wvalue, windex, wlength, out = Buffer.alloc(0)) {
    // novag: wLength = len(out_data) wenn OUT-Daten, sonst gewuenschte IN-Laenge
    const len = out.length ? out.length : wlength;
    const body = Buffer.alloc(1 + 8 + out.length);
    body[0] = 0; // pipe
    body[1] = bm;
    body[2] = breq;
    body.writeUInt16LE(wvalue, 3);
    body.writeUInt16LE(windex, 5);
    body.writeUInt16LE(len, 7);
    if (out.length) {
        out.copy(body, 9);
    }
    return msg(T_CONTROL, tag, 0, body);
}
function bulkOut(tag, pipeByte, data) {
    return msg(T_BULK_OUT, tag, 0, Buffer.concat([Buffer.from([pipeByte]), data]));
}
function bulkIn(tag, pipeByte, length = MAX_BULK_IN) {
    const b = Buffer.alloc(5);
    b[0] = pipeByte;
    b.writeUInt32LE(length, 1);
    return msg(T_BULK_IN, tag, 0, b);
}
function epReset(tag, pipeByte) {
    return msg(T_EP_RESET, tag, 0, Buffer.from([pipeByte]));
}
function epAbort(tag, pipeByte) {
    return msg(T_EP_ABORT, tag, 0, Buffer.from([pipeByte]));
}
function setConfig(tag, value) {
    return msg(T_SET_CONFIG, tag, 0, Buffer.from([value]));
}

// ---- USB configuration descriptor -> where the serial stream lives ----
// FTDI vendor requests like Linux ftdi_sio
const FT_RESET = 0,
    FT_SET_MODEM_CTRL = 1,
    FT_SET_FLOW_CTRL = 2,
    FT_SET_BAUD_RATE = 3,
    FT_SET_DATA = 4,
    FT_SET_LATENCY_TIMER = 9;
// how the chips encode a divisor's eighths
const FT_FRAC = [0, 3, 2, 4, 1, 5, 6, 7];
// CH340/CH341 vendor requests and registers like Linux ch341
const CH_READ_VERSION = 0x5f,
    CH_READ_REG = 0x95,
    CH_WRITE_REG = 0x9a,
    CH_SERIAL_INIT = 0xa1,
    CH_MODEM_CTRL = 0xa4;
const CH_CLOCK = 48000000;

function ftdiDiv(divisor3) {
    const d = (divisor3 >> 3) | (FT_FRAC[divisor3 & 7] << 14);
    // 1.0 and 1.5 have their own codes
    return d === 1 ? 0 : d === 0x4001 ? 1 : d;
}

// wValue and wIndex of SET_BAUD_RATE; bcd = bcdDevice (chip family), ports = interfaces on the chip
function ftdiBaud(baud, bcd, ports, port) {
    if (ports === 1 && bcd < 0x400) {
        throw new Error(`FTDI chip 0x${bcd.toString(16)} (FT8U232AM or older) is not supported`);
    }
    const highSpeed =
        ports > 1
            ? bcd === 0x0700 || bcd === 0x0800 || bcd >= 0x2800
            : (bcd >= 0x0900 && bcd < 0x1000) || bcd >= 0x2800;
    let div;
    if (highSpeed && baud >= 1200 && baud <= 12000000) {
        div = ftdiDiv(Math.floor((8 * 120000000 + 5 * baud) / (10 * baud))) | 0x20000;
    } else if (baud > 0 && baud <= 3000000 && !(highSpeed && baud >= 1200)) {
        div = ftdiDiv(Math.floor((48000000 + baud) / (2 * baud)));
    } else {
        throw new Error(`${baud} baud is out of range for this FTDI chip`);
    }
    const index = div >> 16;
    return [div & 0xffff, highSpeed || ports > 1 ? (index << 8) | port : index];
}

// FTDI puts 2 status bytes in front of every USB packet; pos = where this piece starts in the transfer
function ftdiPayload(data, pos, maxp) {
    const parts = [];
    for (let i = 0; i < data.length;) {
        const off = (pos + i) % maxp;
        const end = Math.min(data.length, i + maxp - off);
        if (off < 2) {
            i = Math.min(end, i + 2 - off);
        }
        parts.push(data.subarray(i, end));
        i = end;
    }
    return Buffer.concat(parts);
}

// CH34x prescaler (low byte) and divisor (high byte); limited = chips with a restricted prescaler
function ch34xDivisor(baud, limited = false) {
    const clkDiv = (ps, fact) => 1 << (12 - 3 * ps - fact);
    const speed = Math.min(Math.max(baud, Math.ceil(CH_CLOCK / (clkDiv(0, 0) * 256))), CH_CLOCK / (clkDiv(3, 0) * 2));
    const ps = [3, 2, 1, 0].find(p => speed > Math.floor(CH_CLOCK / (clkDiv(p, 1) * 512)));
    if (ps === undefined) {
        throw new Error(`${baud} baud is out of range for a CH34x`);
    }
    let fact = 1;
    let cd = clkDiv(ps, fact);
    let div = Math.floor(CH_CLOCK / (cd * speed));
    if (div < 9 || div > 255 || (limited && ps < 3)) {
        div = Math.floor(div / 2);
        cd *= 2;
        fact = 0;
    }
    if (div < 2) {
        throw new Error(`${baud} baud is out of range for a CH34x`);
    }
    if (
        Math.floor((16 * CH_CLOCK) / (cd * div)) - 16 * speed >=
        16 * speed - Math.floor((16 * CH_CLOCK) / (cd * (div + 1)))
    ) {
        div++;
    }
    if (fact === 1 && div % 2 === 0) {
        div /= 2;
        fact = 0;
    }
    return ((0x100 - div) << 8) | (fact << 2) | ps;
}

function chooseLayout(vid, cfg) {
    const ifs = [];
    let cur = null;
    for (let i = 0; i + 2 <= cfg.length;) {
        const len = cfg[i],
            type = cfg[i + 1];
        if (len < 2 || i + len > cfg.length) {
            break;
        }
        if (type === 4 && len >= 9) {
            cur = { num: cfg[i + 2], alt: cfg[i + 3], cls: cfg[i + 5], sub: cfg[i + 6], eps: [] };
            ifs.push(cur);
        } else if (type === 5 && len >= 7 && cur) {
            cur.eps.push({ addr: cfg[i + 2], attr: cfg[i + 3] & 3, maxp: cfg.readUInt16LE(i + 4) });
        }
        i += len;
    }
    const bulk = (itf, dir) => itf.eps.find(e => e.attr === 2 && (e.addr & 0x80) === dir);
    const usable = ifs.filter(f => f.alt === 0 && bulk(f, 0) && bulk(f, 0x80));
    const cdc = usable.find(f => f.cls === 0x0a);
    let driver, data, ctrlIf;
    if (cdc) {
        driver = 'cdc-acm';
        data = cdc;
        const comm = ifs.find(f => f.cls === 0x02 && f.sub === 0x02);
        ctrlIf = comm ? comm.num : 0;
    } else {
        driver = vid === VID_SILABS ? 'cp210x' : vid === VID_FTDI ? 'ftdi' : vid === VID_WCH ? 'ch34x' : 'raw';
        data = usable.find(f => f.cls === 0xff) || usable[0];
        if (!data) {
            throw new Error('no interface with a bulk IN/OUT pair');
        }
        ctrlIf = data.num;
    }
    const ports = ifs.filter(f => f.alt === 0).length;
    if (driver === 'ftdi') {
        // FTDI requests name the port: 0, or A=1, B=2... on multi-port chips
        ctrlIf = ports > 1 ? data.num + 1 : 0;
    }
    const epOut = bulk(data, 0).addr,
        epIn = bulk(data, 0x80).addr;
    // pipe byte = transfer type (2 = bulk) << 4 | endpoint address
    const layout = { driver, ctrlIf, pipeOut: 0x20 | epOut, pipeIn: 0x20 | epIn };
    return driver === 'ftdi' ? { ...layout, ports, maxpIn: bulk(data, 0x80).maxp } : layout;
}

// ---- HTTP Digest Auth (FRITZ!Box AURA SOAP on :49000) ----
function md5(s) {
    return crypto.createHash('md5').update(s).digest('hex');
}
function soapCall(box, user, pass, action, args, nonceState, dbg) {
    return new Promise((resolve, reject) => {
        const service = 'urn:schemas-any-com:service:aura:1';
        const body = Object.entries(args)
            .map(([k, v]) => `<${k}>${String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;')}</${k}>`)
            .join('');
        const env = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:${action} xmlns:u="${service}">${body}</u:${action}></s:Body></s:Envelope>`;
        const doReq = (authHeader, staleRetried) => {
            if (dbg) {
                dbg(`doReq action=${action} authHeader=${authHeader ? `${authHeader.slice(0, 60)}…` : 'null'}`);
            }
            const req = http.request(
                {
                    host: box,
                    port: 49000,
                    path: '/upnp/control/aura',
                    method: 'POST',
                    headers: {
                        'Content-Type': 'text/xml; charset="utf-8"',
                        SOAPAction: `"${service}#${action}"`,
                        ...(authHeader ? { Authorization: authHeader } : {}),
                    },
                },
                res => {
                    let data = '';
                    res.on('data', c => (data += c));
                    // a response cut off halfway never ends
                    res.on('error', reject);
                    res.on('end', () => {
                        if (res.statusCode === 401 && user && user.length > 0) {
                            const wa = res.headers['www-authenticate'] || '';
                            if (dbg) {
                                dbg(`401 action=${action} wa=${wa}`);
                            }
                            const m = /Digest\s+realm="([^"]*)"\s*,\s*nonce="([^"]*)"/i.exec(wa);
                            if (m) {
                                // answer a challenge once, and once more if the box calls our nonce stale
                                if (authHeader && (staleRetried || !/stale=true/i.test(wa))) {
                                    return reject(
                                        new Error(`${action}: HTTP 401 (login rejected, check username and password)`),
                                    );
                                }
                                if (!nonceState.realm || nonceState.realm !== m[1] || nonceState.nonce !== m[2]) {
                                    nonceState.realm = m[1];
                                    nonceState.nonce = m[2];
                                    nonceState.nc = 0;
                                }
                                const esc = s => s.replace(/[\\"]/g, '\\$&');
                                const ha1 = md5(`${user}:${m[1]}:${pass}`);
                                const ha2 = md5(`POST:/upnp/control/aura`);
                                const cnonce = crypto.randomBytes(8).toString('hex');
                                nonceState.nc++;
                                const nc = nonceState.nc.toString(16).padStart(8, '0');
                                const resp = md5(`${ha1}:${m[2]}:${nc}:${cnonce}:auth:${ha2}`);
                                // WICHTIG (novag PROTOCOL.md): uri OHNE fuehrenden Query — exakt der Pfad,
                                // und der Box ist es egal, ob MIT oder OHNE fuehrendem Slash gerechnet wird,
                                // solange HA2 und uri zusammenpassen. Wir nehmen konsistent "/upnp/control/aura".
                                const auth = `Digest username="${esc(user)}", realm="${esc(m[1])}", nonce="${esc(m[2])}", uri="/upnp/control/aura", response="${resp}", algorithm=MD5, qop=auth, nc=${nc}, cnonce="${cnonce}"`;
                                if (dbg) {
                                    dbg(`digest action=${action} user=${user} nc=${nc}`);
                                }
                                doReq(auth, Boolean(authHeader));
                                return;
                            }
                            // 401 OHNE Digest-Challenge (wie bei ConnectDevice mit eingeschraenktem User):
                            // nicht endlos retryen — klarer Fehler.
                            return reject(
                                new Error(
                                    `${action}: HTTP 401 (no digest challenge - user lacks permission "FRITZ!Box settings"/USB remote port)`,
                                ),
                            );
                        }
                        if (res.statusCode >= 400 && authHeader && dbg) {
                            dbg(`reply_with_auth action=${action} HTTP ${res.statusCode} data=${data.slice(0, 100)}`);
                        }
                        if (res.statusCode === 401 && !user) {
                            return reject(new Error(`${action}: HTTP 401 (anonymous not allowed)`));
                        }
                        if (res.statusCode >= 400) {
                            // SOAP-Fault (HTTP 500) ist eine normale fachliche Antwort der Box —
                            // z.B. wenn aurad kurz nach dem AURA-Restart noch nicht bereit ist.
                            if (data.includes('<s:Fault>') || data.includes('Fault')) {
                                return resolve({ _fault: action });
                            }
                            return reject(new Error(`${action}: HTTP ${res.statusCode} ${data.slice(0, 200)}`));
                        }
                        const out = {};
                        const re = /<(New[A-Za-z]+)>([^<]*)</g;
                        let m;
                        while ((m = re.exec(data))) {
                            out[m[1]] = m[2];
                        }
                        resolve(out);
                    });
                },
            );
            req.on('error', reject);
            req.setTimeout(10000, () => req.destroy(new Error('SOAP timeout')));
            req.end(env);
        };
        doReq(null);
    });
}

// USB devices the box offers, readable without login
async function listDevices(soap) {
    const li = await soap('GetListInfo', {});
    if (li && li._fault) {
        throw new Error('GetListInfo SOAP fault (aurad possibly not ready)');
    }
    const list = [];
    for (let i = 0; i < parseInt(li.NewNumber || '0', 10); i++) {
        const d = await soap('GetDeviceByIndex', { NewIndex: i });
        // NewHardwareId looks like "0x10C4;0xEA60;0x0100"
        const m = (d.NewHardwareId || '').toLowerCase().match(/0x([0-9a-f]+);0x([0-9a-f]+)/);
        const [vid, pid] = m ? [m[1], m[2]] : (d.NewDeviceId || '').toLowerCase().split(':');
        list.push({ ...d, vid, pid });
    }
    return list;
}

// "vid:pid:serial" picked in the admin search wins over the manual fields; the serial may contain colons
function selectedDevice(cfg) {
    if (!cfg.device) {
        return cfg;
    }
    const [vid, pid, ...serial] = String(cfg.device).split(':');
    return { ...cfg, vid, pid, serial: serial.join(':') };
}

async function searchDevices(box) {
    const list = await listDevices((action, args) => soapCall(box, '', '', action, args, {}));
    return list.map(d => ({
        value: `${d.vid}:${d.pid}:${d.NewSerialNumber || ''}`,
        label: `${[d.NewManufacturer, d.NewName].filter(Boolean).join(' ') || 'USB device'} (${d.vid}:${d.pid})`,
    }));
}

// checks AURA (connect) and the web API (auto-recovery); changes nothing on the box
async function testLogin({ box, user, password }) {
    if (!box || !user || !password) {
        return { error: 'Enter IP address, username and password first' };
    }
    try {
        // handle 31337 does not exist: only the login is checked
        await soapCall(box, user, password, 'ConnectDevice', { NewDeviceHandle: '31337' }, {});
    } catch (e) {
        return { error: `USB remote port login failed: ${e.message}` };
    }
    const web = new FritzWeb(box, user, password);
    try {
        await web.getAura();
    } catch (e) {
        return { error: `Web interface login failed (needed for auto-recovery): ${e.message}` };
    } finally {
        await web.logout();
    }
    return { result: 'Login OK' };
}

// ---- AURA data-link reader ----
class LinkReader {
    constructor() {
        this.buf = Buffer.alloc(0);
        this.waiters = [];
    }
    feed(chunk) {
        this.buf = Buffer.concat([this.buf, chunk]);
        while (this.buf.length >= 8) {
            const len = this.buf.readUInt16LE(0);
            if (len < 8 || this.buf.length < len) {
                break;
            }
            const raw = this.buf.slice(0, len);
            this.buf = this.buf.slice(len);
            const m = {
                type: raw.readUInt16LE(2),
                tag: raw.readUInt16LE(4),
                status: raw.readUInt16LE(6),
                body: raw.slice(8),
                raw,
                get data() {
                    return this.body.slice(1);
                },
            };
            const w = this.waiters.findIndex(x => x.type === m.type && (x.tag === NO_TAG || x.tag === m.tag));
            if (w >= 0) {
                const [item] = this.waiters.splice(w, 1);
                item.resolve(m);
            } else if (this.onMsg) {
                this.onMsg(m);
            }
        }
    }
    request(type, tag, timeoutMs = 10000) {
        return new Promise((resolve, reject) => {
            const w = { type, tag, resolve, reject };
            this.waiters.push(w);
            // not an adapter timer: release() still needs a timeout while the adapter unloads
            AbortSignal.timeout(timeoutMs).addEventListener('abort', () => {
                const i = this.waiters.indexOf(w);
                if (i >= 0) {
                    this.waiters.splice(i, 1);
                    reject(new Error(`AURA timeout type=0x${type.toString(16)} tag=0x${tag.toString(16)}`));
                }
            });
        });
    }
    rejectAll(err) {
        for (const w of this.waiters.splice(0)) {
            w.reject(err);
        }
    }
}

// js-controller kills slow unloads (common.stopTimeout), so stop() waits only this long
// not an adapter timer: the adapter refuses new timers while it is shutting down
function within(promise, ms) {
    return Promise.race([promise, new Promise(r => AbortSignal.timeout(ms).addEventListener('abort', r))]);
}

class AuraBridge {
    constructor(adapter, cfg) {
        this.adapter = adapter;
        cfg = selectedDevice(cfg);
        // the admin limits do not apply to values written to the object directly
        const port = Math.trunc(Number(cfg.listenPort));
        cfg = {
            ...cfg,
            listenPort: port >= 1 && port <= 65535 ? port : 9100,
            restartMinInterval: Math.min(Math.max(Number(cfg.restartMinInterval) || 60, 10), 3600),
        };
        this.cfg = cfg;
        this.weDisabled = false;
        this.vid = parseInt(cfg.vid, 16);
        this.pid = parseInt(cfg.pid, 16);
        this.nonceState = {};
        this.dbg = line => this.adapter.log.debug(`[soap] ${line}`);
        this.sock = null;
        this.reader = new LinkReader();
        this.reader.onMsg = m => this.onMsg(m);
        this.tcpServer = null;
        this.client = null;
        this.inTag = 0;
        this.outTag = 0;
        this.ctrlN = 0;
        this.inPosted = 0;
        this.inPos = new Map();
        this.outPending = new Map();
        this.stopped = false;
        this.healthTimer = null;
        this.reconnectTimer = null;
        this.stats = { rx: 0, tx: 0, sessions: 0 };
        this.statsTimers = {};
        this.statsWritten = {};
        this.restarts = 0;
        this._lastRestart = 0;
        this._foreignSince = 0;
        this.layout = null;
        this.ready = false;
        this.maxOut = 4096;
        this.inErrors = [];
        this.handle = null;
        this.connecting = null;
    }

    log(msg) {
        this.adapter.log.info(msg);
    }

    // write each byte counter at most 1x/s; a trailing timer writes the latest value
    flushStats(stateId, key) {
        if (this.statsTimers[key]) {
            return;
        }
        const write = () => {
            this.statsTimers[key] = null;
            this.statsWritten[key] = Date.now();
            this.adapter.setState(stateId, this.stats[key], true);
        };
        const delayMs = (this.statsWritten[key] || 0) + 1000 - Date.now();
        if (delayMs > 0) {
            this.statsTimers[key] = this.adapter.setTimeout(write, delayMs);
        } else {
            write();
        }
    }

    async soap(action, args) {
        // novag-master: GetListInfo/GetDeviceByIndex laufen ANONYM (ohne Auth, HTTP 200),
        // nur ConnectDevice/DisconnectDevice brauchen Digest. Ohne Cred entfaellt der
        // 401-Challenge-Umweg komplett.
        const READ = action === 'GetListInfo' || action === 'GetDeviceByIndex' || action === 'GetVersion';
        const reply = await soapCall(
            this.cfg.box,
            READ ? '' : this.cfg.user,
            READ ? '' : this.cfg.password,
            action,
            args,
            this.nonceState,
            this.dbg,
        );
        // a fault is a refusal here; testLogin and the list calls handle faults themselves
        if (reply._fault && (action === 'ConnectDevice' || action === 'DisconnectDevice')) {
            throw new Error(`${action}: SOAP fault`);
        }
        return reply;
    }

    async findDevice() {
        const list = await listDevices((action, args) => this.soap(action, args));
        const d = list.find(
            x =>
                // as numbers: "0x10C4", "10c4 " and "403" are valid input
                parseInt(x.vid, 16) === this.vid &&
                parseInt(x.pid, 16) === this.pid &&
                (!this.cfg.serial || !x.NewSerialNumber || x.NewSerialNumber === this.cfg.serial),
        );
        return d
            ? { handle: d.NewDeviceHandle, status: d.NewStatus, clientIp: d.NewClientIP, name: d.NewDeviceName }
            : { notFound: true };
    }

    // Auto-Recovery: USB-Fernanschluss ueber Web-API kurz aus/an, damit die Box
    // ein haengendes/belegtes Geraet freigibt. Rate-Limit via restartMinInterval.
    async restartAura(reason) {
        const minGap = this.cfg.restartMinInterval * 1000;
        const delayMs = this._lastRestart + minGap - Date.now();
        if (delayMs > 0) {
            this.adapter.log.debug(`restart requested (${reason}), rate limit: waiting ${Math.round(delayMs / 1000)}s`);
            await new Promise(r => this.adapter.setTimeout(r, delayMs));
        }
        if (this.stopped) {
            return;
        }
        this._lastRestart = Date.now();
        const web = new FritzWeb(this.cfg.box, this.cfg.user, this.cfg.password);
        try {
            const before = await web.getAura();
            // stop() is done by now or running: switching the port off would leave it off
            if (this.stopped) {
                return;
            }
            // switched off by the user, not by an interrupted restart of ours: leave it off
            if (String(before.enabled) === '0' && !this.weDisabled) {
                this.adapter.setState('info.status', 'USB remote port is switched off in the FRITZ!Box', true);
                return;
            }
            // count and report only a restart that really happens
            this.log(`restart USB remote port via web API: ${reason}`);
            this.restarts++;
            this.adapter.setState('info.restarts', this.restarts, true);
            this.weDisabled = true;
            await web.setAura({ enabled: '0' });
            // wait up to 20s until aurad stops answering
            for (let i = 0; i < 20 && !this.stopped; i++) {
                try {
                    await this.soap('GetListInfo', {});
                } catch {
                    break;
                }
                await this.adapter.delay(1000);
            }
            await this.adapter.delay(2000);
            // keep the printer and storage choices, "other devices" is the one we need
            await web.setAura({
                enabled: '1',
                aura4other: '1',
                aura4printer: String(before.aura4printer ?? '0'),
                aura4storage: String(before.aura4storage ?? '0'),
            });
            this.weDisabled = false;
            this.log('USB remote port enabled again');
        } finally {
            await web.logout();
        }
        // wait up to 60s until the device is offered and free again
        for (let i = 0; i < 30 && !this.stopped; i++) {
            try {
                if ((await this.findDevice()).status === '0') {
                    return;
                }
            } catch {
                // aurad still starting
            }
            await this.adapter.delay(2000);
        }
    }

    async start() {
        this.stopped = false;
        // TCP server for local clients (e.g. Zigbee2MQTT) first
        while (!this.stopped) {
            try {
                this.tcpServer = net.createServer(sock => this.onClient(sock));
                await new Promise((res, rej) => {
                    this.tcpServer.once('error', rej);
                    this.tcpServer.listen(this.cfg.listenPort, this.cfg.listenHost || '0.0.0.0', res);
                });
                break;
            } catch (e) {
                this.adapter.log.warn(`cannot open local TCP port: ${e.message}, retry in ${LISTEN_RETRY / 1000}s`);
                this.adapter.setState('info.connection', false, true);
                this.adapter.setState('info.status', `cannot open TCP port ${this.cfg.listenPort}: ${e.message}`, true);
                await new Promise(r => {
                    this.reconnectTimer = this.adapter.setTimeout(r, LISTEN_RETRY);
                });
            }
        }
        if (this.stopped) {
            return;
        }
        this.log(`local TCP port ${this.cfg.listenPort} listening`);
        // register the used TCP port with the controller (js-controller >= 8), must never block startup
        try {
            if (
                this.adapter.supportsFeature &&
                this.adapter.supportsFeature('CONTROLLER_USED_RESOURCES') &&
                this.adapter.registerUsedResource
            ) {
                await this.adapter.registerUsedResource('tcpPort', {
                    port: this.cfg.listenPort,
                    bind: this.cfg.listenHost || '0.0.0.0',
                });
            }
        } catch (e) {
            this.log(`registerUsedResource failed: ${e.message}`);
        }
        this.adapter.setState('info.connection', false, true);
        this.adapter.setState('info.client', false, true);
        this.connectLoop();
    }

    onClient(sock) {
        if (this.client) {
            try {
                this.client.destroy();
            } catch {
                // ignore
            }
        }
        this.client = sock;
        // notice a peer that vanished without closing the connection
        sock.setKeepAlive(true, 10000);
        this.adapter.setState('info.client', true, true);
        this.log(`TCP-Client connected: ${sock.remoteAddress}:${sock.remotePort}`);
        sock.on('data', d => {
            this.stats.tx += d.length;
            this.flushStats('info.txBytes', 'tx');
            for (let i = 0; this.ready && i < d.length; i += this.maxOut) {
                this.outTag = (this.outTag % TAG_OUT_SPAN) + 1;
                this.outPending.set(this.outTag, Date.now());
                this.send(bulkOut(this.outTag, this.layout.pipeOut, d.subarray(i, i + this.maxOut)));
            }
        });
        sock.on('close', () => {
            if (this.client === sock) {
                this.client = null;
                this.adapter.setState('info.client', false, true);
                this.log('TCP client disconnected');
            }
        });
        sock.on('error', () => {});
    }

    async connectLoop() {
        while (!this.stopped) {
            let loginFailed = false;
            try {
                await this.session();
            } catch (e) {
                loginFailed = LOGIN_ERROR.test(e.message);
                if (!this.stopped) {
                    this.log(`session ended: ${e.message}`);
                }
            }
            // releases socket and timers if the session failed halfway; while stopping,
            // stop() does that after it has released the device over the same link
            if (!this.stopped) {
                this.teardown();
                this.adapter.setState('info.connection', false, true);
                this.adapter.setState(
                    'info.status',
                    loginFailed
                        ? `login rejected, check username, password and user rights (next attempt in ${LOGIN_RETRY / 60000} min)`
                        : 'waiting for device...',
                    true,
                );
                await new Promise(r => {
                    this.reconnectTimer = this.adapter.setTimeout(r, loginFailed ? LOGIN_RETRY : 5000);
                });
            }
        }
    }

    async session() {
        let dev;
        try {
            dev = await this.findDevice();
        } catch (e) {
            if (this.stopped) {
                return;
            }
            // no SOAP answer: remote USB port switched off or aurad hung
            this.adapter.setState('info.status', `SOAP error: ${e.message}`, true);
            await this.restartAura(`aurad does not answer (${e.message.slice(0, 60)})`);
            throw e;
        }
        if (this.stopped) {
            return;
        }
        if (dev.notFound) {
            this.adapter.setState('info.status', 'USB device not found on box', true);
            throw new Error('device not offered');
        }
        if (dev.status !== '0') {
            const stealAfter = Number(this.cfg.stealAfter) || 0;
            const ourIp = await this.getOurIp();
            if (this.stopped) {
                return;
            }
            if (dev.clientIp && dev.clientIp === ourIp) {
                // our own crashed session still holds the device
                this._foreignSince = 0;
                await this.restartAura(`device still bound to us (${dev.clientIp}, status ${dev.status})`);
            } else if (stealAfter > 0) {
                const now = Date.now();
                this._foreignSince = this._foreignSince || now;
                const held = (now - this._foreignSince) / 1000;
                if (held >= stealAfter) {
                    this._foreignSince = 0;
                    await this.restartAura(`device held by ${dev.clientIp || '?'} for ${Math.round(held)}s`);
                } else {
                    this.adapter.setState(
                        'info.status',
                        `device in use by ${dev.clientIp || '?'}, takeover in ${Math.round(stealAfter - held)}s`,
                        true,
                    );
                }
            } else {
                this.adapter.setState(
                    'info.status',
                    `device in use (status ${dev.status}, client ${dev.clientIp || '?'})`,
                    true,
                );
            }
            throw new Error('device in use');
        }
        this._foreignSince = 0;
        // data link
        const sock = net.createConnection({ host: this.cfg.box, port: AURA_PORT });
        this.sock = sock;
        sock.setNoDelay(true);
        const closed = new Promise(res => sock.once('close', () => res()));
        await new Promise((res, rej) => {
            sock.once('connect', res);
            sock.once('error', rej);
        });
        if (this.stopped) {
            return;
        }
        this.reader = new LinkReader();
        this.reader.onMsg = m => this.onMsg(m);
        const reader = this.reader;
        sock.on('data', c => reader.feed(c));
        // a late event of an old socket must not tear down the next session
        const lost = () => this.sock === sock && this.teardown();
        sock.on('close', lost);
        sock.on('error', lost);

        const ackP = this.reader.request(T_HELLO | REPLY, NO_TAG);
        ackP.catch(() => {}); // unhandled-rejection-Schutz; race unten konsumiert ggf. noch
        this.send(hello());
        // ConnectDevice must come from the same IPv4 as the TCP connection;
        // 300 ms make sure the box has parked that connection
        await new Promise(r => this.adapter.setTimeout(r, 300));
        for (let attempt = 0; attempt < 5; attempt++) {
            if (this.stopped) {
                return;
            }
            try {
                // stop() waits for this to release the device again
                this.connecting = this.soap('ConnectDevice', { NewDeviceHandle: dev.handle }).then(() => {
                    this.handle = dev.handle;
                });
                await this.connecting;
                break;
            } catch (e) {
                if (attempt === 4 || LOGIN_ERROR.test(e.message)) {
                    throw e;
                }
                this.log(
                    `ConnectDevice attempt ${attempt + 1} failed (${e.message.slice(0, 60)}), retry in ${(attempt + 1) * 2}s`,
                );
                await new Promise(r => this.adapter.setTimeout(r, (attempt + 1) * 2000));
            }
        }
        if (this.stopped) {
            return;
        }
        const ack = await Promise.race([
            ackP,
            new Promise((_, rej) => this.adapter.setTimeout(() => rej(new Error('HELLO-ACK timeout')), 10000)),
        ]);
        if (ack.status !== 0 || ack.raw.length < 36) {
            throw new Error(`unexpected hello ack (status=${ack.status}, len=${ack.raw.length})`);
        }
        try {
            const maxOut = Math.min(ack.raw.readUInt16LE(32) || 4096, 8192);
            this.maxCtrl = ack.raw.readUInt16LE(34) || 255;
            this.log(`AURA session established: handle ${dev.handle}, max_out=${maxOut}`);

            this.maxOut = maxOut;
            this.layout = null;
            this.layout = await this.readLayout();
            await this.request(setConfig(TAG_SETUP + 1, 1), T_SET_CONFIG);
            await this.request(epReset(TAG_SETUP + 2, this.layout.pipeOut), T_EP_RESET);
            await this.request(epReset(TAG_SETUP + 3, this.layout.pipeIn), T_EP_RESET);
            await this.lineSetup();
            if (this.stopped) {
                return;
            }
            this.inErrors = [];
            this.outPending.clear();
            this.inPos.clear();
            this.stats.sessions++;
            this.inPosted = 0;
            for (let i = 0; i < IN_DEPTH; i++) {
                this.postIn();
            }
            this.ready = true;
            this.adapter.setState('info.connection', true, true);
            this.adapter.setState(
                'info.status',
                `connected: ${dev.name || 'USB device'} (${this.cfg.vid}:${this.cfg.pid})`,
                true,
            );
            this.log(`Bridge ready on port ${this.cfg.listenPort}`);
        } catch (e) {
            // a refused request leaves the link usable; after a timeout DisconnectDevice could hang aurad
            if (!this.stopped && this.sock === sock && !/timeout|closed/i.test(e.message)) {
                await this.release().catch(err => this.log(`release failed: ${err.message}`));
            }
            throw e;
        }

        // health monitor
        this.healthTimer = this.adapter.setInterval(() => this.healthCheck(), 10000);
        // wait until socket closes
        await closed;
    }

    send(buf) {
        if (!this.sock) {
            throw new Error('AURA connection closed');
        }
        this.sock.write(buf);
    }

    // send a request and wait for its reply (same tag)
    request(buf, type) {
        const reply = this.reader.request(type | REPLY, buf.readUInt16LE(4), 5000);
        this.send(buf);
        return reply;
    }

    // our own IP as the box reports it for AURA clients
    getOurIp() {
        if (this._ourIp) {
            return Promise.resolve(this._ourIp);
        }
        return new Promise(resolve => {
            const s = net.createConnection({ host: this.cfg.box, port: AURA_PORT }, () => {
                const ip = s.localAddress;
                s.destroy();
                this._ourIp = ip;
                resolve(ip);
            });
            s.on('error', () => resolve(null));
            s.setTimeout(5000, () => {
                s.destroy();
                resolve(null);
            });
        });
    }

    async readLayout() {
        const head = await this.ctrl(0x80, 6, 0x0200, 0, 9);
        if (head.length < 9 || head[1] !== 2) {
            throw new Error('bad config descriptor');
        }
        const total = head.readUInt16LE(2);
        const cfg = await this.ctrl(0x80, 6, 0x0200, 0, Math.min(total, this.maxCtrl || 255));
        const layout = chooseLayout(parseInt(this.cfg.vid, 16), cfg);
        if (layout.driver === 'ftdi') {
            // bcdDevice tells the chip family, which encodes line speeds its own way
            const dev = await this.ctrl(0x80, 6, 0x0100, 0, 18);
            if (dev.length < 14) {
                throw new Error('short device descriptor');
            }
            layout.bcd = dev.readUInt16LE(12);
        }
        return layout;
    }

    async ctrl(bm, req, value, index, length = 0, data = Buffer.alloc(0)) {
        this.ctrlN = (this.ctrlN + 1) & 0x0fff;
        const tag = TAG_CTRL + this.ctrlN;
        const m = await this.request(control(tag, bm, req, value, index, length, data), T_CONTROL);
        if (m.status !== ST_OK) {
            throw new Error(`control failed status 0x${m.status.toString(16)}`);
        }
        return m.data;
    }

    // like Linux open(): baud rate, 8N1, no handshake, then DTR/RTS
    async lineSetup() {
        const { driver, ctrlIf } = this.layout,
            baud = Number(this.cfg.baud) || 115200;
        if (driver === 'cdc-acm') {
            const line = Buffer.alloc(7);
            line.writeUInt32LE(baud, 0);
            line[6] = 8;
            await this.ctrl(0x21, 0x20, 0, ctrlIf, 0, line);
            // Espressif turns DTR/RTS changes into chip resets: leave them alone there
            if (parseInt(this.cfg.vid, 16) !== VID_ESPRESSIF) {
                await this.ctrl(0x21, 0x22, 3, ctrlIf);
            }
        } else if (driver === 'cp210x') {
            const rate = Buffer.alloc(4);
            rate.writeUInt32LE(baud, 0);
            await this.ctrl(0x41, CP_IFC_ENABLE, 1, ctrlIf);
            await this.ctrl(0x41, CP_SET_BAUDRATE, 0, ctrlIf, 0, rate);
            await this.ctrl(0x41, CP_SET_LINE_CTL, 0x0800, ctrlIf); // 8N1
            const flow = await this.ctrl(0xc1, CP_GET_FLOW, 0, ctrlIf, 16);
            if (flow.length !== 16) {
                throw new Error(`GET_FLOW returned ${flow.length} bytes`);
            }
            const next = Buffer.from(flow);
            // no hardware or XON/XOFF handshake, DTR and RTS static on
            next.writeUInt32LE(((flow.readUInt32LE(0) & ~0x7b) | 0x01) >>> 0, 0);
            next.writeUInt32LE(((flow.readUInt32LE(4) & ~0xc3) | 0x40) >>> 0, 4);
            next.writeUInt32LE(128, 8);
            next.writeUInt32LE(128, 12);
            await this.ctrl(0x41, CP_SET_FLOW, 0, ctrlIf, 0, next);
            await this.ctrl(0x41, CP_SET_MHS, 0x0303, ctrlIf);
        } else if (driver === 'ftdi') {
            const [value, index] = ftdiBaud(baud, this.layout.bcd, this.layout.ports, ctrlIf);
            await this.ctrl(0x40, FT_RESET, 0, ctrlIf);
            await this.ctrl(0x40, FT_SET_LATENCY_TIMER, 16, ctrlIf);
            await this.ctrl(0x40, FT_SET_DATA, 0x0008, ctrlIf); // 8N1
            await this.ctrl(0x40, FT_SET_BAUD_RATE, value, index);
            await this.ctrl(0x40, FT_SET_FLOW_CTRL, 0, ctrlIf);
            await this.ctrl(0x40, FT_SET_MODEM_CTRL, 0x0303, ctrlIf);
        } else if (driver === 'ch34x') {
            const version = await this.ctrl(0xc0, CH_READ_VERSION, 0, 0, 2);
            if (!version.length) {
                throw new Error('CH34x version read returned no data');
            }
            await this.ctrl(0x40, CH_SERIAL_INIT, 0, 0);
            let limited = false;
            try {
                await this.ctrl(0xc0, CH_READ_REG, 0x05, 0, 2);
            } catch (e) {
                // like Linux: chips that stall this read have a limited prescaler
                if (!/control failed/.test(e.message)) {
                    throw e;
                }
                limited = true;
            }
            let div = ch34xDivisor(baud, limited);
            if (version[0] > 0x27) {
                div |= 0x80; // send data at once rather than waiting for a full packet
            }
            await this.ctrl(0x40, CH_WRITE_REG, 0x1312, div);
            if (version[0] >= 0x30) {
                await this.ctrl(0x40, CH_WRITE_REG, 0x2518, 0xc3); // 8N1
            }
            // DTR and RTS on, the chip's bits are active low
            await this.ctrl(0x40, CH_MODEM_CTRL, ~0x60 & 0xffff, 0);
        }
    }

    postIn() {
        this.inTag = (this.inTag + 1) % TAG_IN_SPAN;
        this.inPosted++;
        this.send(bulkIn(TAG_IN_BASE + this.inTag, this.layout.pipeIn, MAX_BULK_IN));
    }

    onMsg(m) {
        if (m.type === (T_BULK_IN | REPLY)) {
            if (m.status === ST_OK || m.status === ST_MORE) {
                let data = m.data;
                if (this.layout.driver === 'ftdi') {
                    // one transfer can arrive in pieces: remember where the next one starts
                    const pos = this.inPos.get(m.tag) || 0;
                    if (m.status === ST_MORE) {
                        this.inPos.set(m.tag, pos + data.length);
                    } else {
                        this.inPos.delete(m.tag);
                    }
                    data = ftdiPayload(data, pos, this.layout.maxpIn);
                }
                if (data.length) {
                    this.stats.rx += data.length;
                    this.flushStats('info.rxBytes', 'rx');
                    if (this.client) {
                        this.client.write(data);
                    }
                }
                if (m.status === ST_OK) {
                    this.inPosted--;
                    if (this.ready) {
                        this.postIn();
                    }
                }
            } else {
                this.inPosted--;
                if (m.status === ST_CANCELLED || !this.ready) {
                    return;
                }
                const now = Date.now();
                this.inErrors = this.inErrors.filter(t => now - t < IN_ERR_WINDOW).concat(now);
                if (this.inErrors.length > IN_ERR_MAX) {
                    this.log(`bulk IN failing repeatedly, last status 0x${m.status.toString(16)}`);
                    this.teardown();
                } else {
                    this.postIn();
                }
            }
        } else if (m.type === (T_BULK_OUT | REPLY)) {
            this.outPending.delete(m.tag);
            if (m.status !== ST_OK) {
                this.teardown();
            }
        }
    }

    async healthCheck() {
        if (!this.sock || this.stopped) {
            return;
        }
        if ([...this.outPending.values()].some(t => Date.now() - t > OUT_TIMEOUT)) {
            this.log('bulk OUT not completing');
            this.teardown();
            return;
        }
        try {
            this.ctrlN = (this.ctrlN + 1) & 0x0fff;
            const tag = TAG_HEALTH + this.ctrlN;
            await this.request(control(tag, 0x80, 6, 0x0100, 0, 18), T_CONTROL);
        } catch {
            this.teardown();
        }
    }

    teardown() {
        this.ready = false;
        this.connecting = null;
        if (this.healthTimer) {
            this.adapter.clearInterval(this.healthTimer);
            this.healthTimer = null;
        }
        if (this.reader) {
            this.reader.rejectAll(new Error('AURA connection closed'));
        }
        if (this.sock) {
            try {
                this.sock.destroy();
            } catch {
                // ignore
            }
            this.sock = null;
        }
        this.adapter.setState('info.connection', false, true);
        // never send DisconnectDevice after a dropped link, it hangs aurad;
        // the next session() frees the device via restartAura
    }

    // only on a healthy link: DisconnectDevice after a dropped link hangs the box daemon
    async release() {
        this.ready = false;
        if (this.layout) {
            const { pipeIn, pipeOut, driver, ctrlIf } = this.layout;
            try {
                await this.request(epAbort(TAG_SETUP + 8, pipeIn), T_EP_ABORT);
                await this.request(epAbort(TAG_SETUP + 9, pipeOut), T_EP_ABORT);
                if (driver === 'cp210x') {
                    await this.ctrl(0x41, CP_SET_MHS, 0x0300, ctrlIf);
                    await this.ctrl(0x41, CP_IFC_ENABLE, 0, ctrlIf);
                } else if (driver === 'ftdi') {
                    await this.ctrl(0x40, FT_SET_FLOW_CTRL, 0, ctrlIf);
                    await this.ctrl(0x40, FT_SET_MODEM_CTRL, 0x0300, ctrlIf);
                } else if (driver === 'ch34x') {
                    await this.ctrl(0x40, CH_MODEM_CTRL, 0xffff, 0);
                }
            } catch (e) {
                this.log(`endpoint cleanup incomplete: ${e.message}`);
            }
        }
        if (this.sock) {
            await this.soap('DisconnectDevice', { NewDeviceHandle: this.handle });
        }
    }

    async stop() {
        this.stopped = true;
        // set from ConnectDevice on, also while the session setup is still running
        if (this.connecting) {
            await within(
                this.connecting.then(
                    () => this.release().catch(e => this.log(`release failed: ${e.message}`)),
                    () => {},
                ),
                3000,
            );
        }
        if (this.reconnectTimer) {
            this.adapter.clearTimeout(this.reconnectTimer);
        }
        this.teardown();
        // never leave the USB remote port off because we were stopped in the middle of a restart
        if (this.weDisabled) {
            const web = new FritzWeb(this.cfg.box, this.cfg.user, this.cfg.password);
            const enable = async () => {
                try {
                    await web.setAura({ enabled: '1' });
                    this.weDisabled = false;
                } catch (e) {
                    this.log(`re-enabling the USB remote port failed: ${e.message}`);
                }
                await web.logout();
            };
            await within(enable(), 5000);
            if (this.weDisabled) {
                this.log('USB remote port may still be switched off, check the FRITZ!Box');
            }
        }
        if (this.tcpServer) {
            try {
                this.tcpServer.close();
            } catch {
                // ignore
            }
        }
        if (this.client) {
            try {
                this.client.destroy();
            } catch {
                // ignore
            }
        }
    }
}

let adapter;
let bridge;

function startAdapter(options = {}) {
    options = Object.assign({}, options);
    adapter = utils.adapter(
        Object.assign({}, options, {
            name: 'fritzbox-usb',
            ready: () => {
                const cfg = selectedDevice(adapter.config);
                if (!cfg.box || !cfg.user || !cfg.password || !cfg.vid || !cfg.pid) {
                    // stay alive so the device search and login test in the settings work
                    adapter.log.warn('Please enter FRITZ!Box address, login and USB device in the settings');
                    adapter.setState('info.status', 'not configured', true);
                    return;
                }
                bridge = new AuraBridge(adapter, adapter.config);
                bridge.start().catch(e => adapter.log.error(`start error: ${e.message}`));
            },
            message: async obj => {
                if (!obj?.callback) {
                    return;
                }
                const data = obj.message || {};
                let reply;
                try {
                    if (obj.command === 'listDevices') {
                        reply = data.box ? await searchDevices(data.box) : [];
                    } else if (obj.command === 'testLogin') {
                        reply = await testLogin(data);
                    } else {
                        reply = { error: 'unknown command' };
                    }
                } catch (e) {
                    adapter.log.warn(`${obj.command} failed: ${e.message}`);
                    reply = obj.command === 'listDevices' ? [] : { error: e.message };
                }
                adapter.sendTo(obj.from, obj.command, reply, obj.callback);
            },
            unload: callback => {
                Promise.resolve(bridge && bridge.stop()).finally(callback);
            },
        }),
    );
}

if (require.main !== module) {
    module.exports = startAdapter;
    module.exports.internals = {
        testLogin,
        chooseLayout,
        AuraBridge,
        FritzWeb,
        selectedDevice,
        ftdiBaud,
        ftdiPayload,
        ch34xDivisor,
    };
} else {
    startAdapter();
}
