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
            throw new Error(
                `Web login failed: user=${JSON.stringify(this.user)} pwlen=${this.password ? this.password.length : 0} BlockTime=${bt ? bt[1] : '?'}`,
            );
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
            cur.eps.push({ addr: cfg[i + 2], attr: cfg[i + 3] & 3 });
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
        if (vid === VID_FTDI || vid === VID_WCH) {
            throw new Error('FTDI and CH34x adapters are not supported yet');
        }
        driver = vid === VID_SILABS ? 'cp210x' : 'raw';
        data = usable.find(f => f.cls === 0xff) || usable[0];
        if (!data) {
            throw new Error('no interface with a bulk IN/OUT pair');
        }
        ctrlIf = data.num;
    }
    const epOut = bulk(data, 0).addr,
        epIn = bulk(data, 0x80).addr;
    // pipe byte = transfer type (2 = bulk) << 4 | endpoint address
    return { driver, ctrlIf, pipeOut: 0x20 | epOut, pipeIn: 0x20 | epIn };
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
        const doReq = authHeader => {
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
                    res.on('end', () => {
                        if (res.statusCode === 401 && user && user.length > 0) {
                            const wa = res.headers['www-authenticate'] || '';
                            if (dbg) {
                                dbg(`401 action=${action} wa=${wa}`);
                            }
                            const m = /Digest\s+realm="([^"]*)"\s*,\s*nonce="([^"]*)"/i.exec(wa);
                            if (m) {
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
                                doReq(auth);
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
                        if (res.statusCode === 401 && authHeader) {
                            // Nonce abgelaufen/ungueltig (stale=true) -> einmal frischen Nonce holen und wiederholen
                            const wa = res.headers['www-authenticate'] || '';
                            const m = /Digest\s+realm="([^"]*)"\s*,\s*nonce="([^"]*)"(?:\s*,\s*stale=(\w+))?/i.exec(wa);
                            if (m && /stale=true/i.test(wa)) {
                                nonceState.realm = m[1];
                                nonceState.nonce = m[2];
                                nonceState.nc = 0;
                                const esc = s => s.replace(/[\\"]/g, '\\$&');
                                const ha1 = md5(`${user}:${m[1]}:${pass}`);
                                const ha2 = md5(`POST:/upnp/control/aura`);
                                const cnonce = crypto.randomBytes(8).toString('hex');
                                nonceState.nc++;
                                const nc = nonceState.nc.toString(16).padStart(8, '0');
                                const resp = md5(`${ha1}:${m[2]}:${nc}:${cnonce}:auth:${ha2}`);
                                const auth2 = `Digest username="${esc(user)}", realm="${esc(m[1])}", nonce="${esc(m[2])}", uri="/upnp/control/aura", response="${resp}", algorithm=MD5, qop=auth, nc=${nc}, cnonce="${cnonce}"`;
                                doReq(auth2);
                                return;
                            }
                            return reject(new Error(`${action}: HTTP 401 (Digest abgelehnt): ${wa.slice(0, 120)}`));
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
            w.timer = setTimeout(() => {
                const i = this.waiters.indexOf(w);
                if (i >= 0) {
                    this.waiters.splice(i, 1);
                    reject(new Error(`AURA timeout type=0x${type.toString(16)} tag=0x${tag.toString(16)}`));
                }
            }, timeoutMs);
        });
    }
    rejectAll(err) {
        for (const w of this.waiters.splice(0)) {
            clearTimeout(w.timer);
            w.reject(err);
        }
    }
}

class AuraBridge {
    constructor(adapter, cfg) {
        this.adapter = adapter;
        this.cfg = cfg;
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
        this.outPending = new Map();
        this.stopped = false;
        this.healthTimer = null;
        this.reconnectTimer = null;
        this.stats = { rx: 0, tx: 0, sessions: 0 };
        this.restarts = 0;
        this._lastRestart = 0;
        this._foreignSince = 0;
        this.layout = null;
        this.ready = false;
        this.maxOut = 4096;
        this.inErrors = [];
        this.handle = null;
    }

    log(msg) {
        this.adapter.log.info(msg);
    }

    // Byte-Counter max. 1x/s in die DB schreiben (sonst State-Spam bei jedem Paket)
    flushStats(stateId, key) {
        const now = Date.now();
        if (!this._statsFlush || now - this._statsFlush > 1000) {
            this._statsFlush = now;
            this.adapter.setState(stateId, this.stats[key], true);
        }
    }

    async soap(action, args) {
        // novag-master: GetListInfo/GetDeviceByIndex laufen ANONYM (ohne Auth, HTTP 200),
        // nur ConnectDevice/DisconnectDevice brauchen Digest. Ohne Cred entfaellt der
        // 401-Challenge-Umweg komplett.
        const READ = action === 'GetListInfo' || action === 'GetDeviceByIndex' || action === 'GetVersion';
        return soapCall(
            this.cfg.box,
            READ ? '' : this.cfg.user,
            READ ? '' : this.cfg.password,
            action,
            args,
            this.nonceState,
            this.dbg,
        );
    }

    async findDevice() {
        const li = await this.soap('GetListInfo', {});
        if (li && li._fault) {
            throw new Error(`GetListInfo SOAP fault (aurad possibly not ready)`);
        }
        const n = parseInt(li.NewNumber || '0', 10);
        const list = [];
        for (let i = 0; i < n; i++) {
            list.push(await this.soap('GetDeviceByIndex', { NewIndex: i }));
        }
        for (const d of list) {
            // FRITZ!Box liefert VID/PID in NewHardwareId als "0x10C4;0xEA60;0x0100"
            const hw = (d.NewHardwareId || '').toLowerCase();
            const m = hw.match(/0x([0-9a-f]+);0x([0-9a-f]+)/);
            const id = m ? `${m[1]}:${m[2]}` : (d.NewDeviceId || '').toLowerCase();
            if (id === `${this.cfg.vid.toLowerCase()}:${this.cfg.pid.toLowerCase()}`) {
                if (this.cfg.serial && d.NewSerialNumber && d.NewSerialNumber !== this.cfg.serial) {
                    continue;
                }
                return {
                    handle: d.NewDeviceHandle,
                    status: d.NewStatus,
                    clientIp: d.NewClientIP,
                    name: d.NewDeviceName,
                    list,
                };
            }
        }
        return { notFound: true, list };
    }

    // Auto-Recovery: USB-Fernanschluss ueber Web-API kurz aus/an, damit die Box
    // ein haengendes/belegtes Geraet freigibt. Rate-Limit via restartMinInterval.
    async restartAura(reason) {
        const minGap = (Number(this.cfg.restartMinInterval) || 60) * 1000;
        const wait = this._lastRestart + minGap - Date.now();
        if (wait > 0) {
            this.log(`restart requested (${reason}), rate limit: waiting ${Math.round(wait / 1000)}s`);
            await new Promise(r => this.adapter.setTimeout(r, wait));
        }
        this.log(`restart USB remote port via web API: ${reason}`);
        this._lastRestart = Date.now();
        this.restarts++;
        this.adapter.setState('info.restarts', this.restarts, true);
        const web = new FritzWeb(this.cfg.box, this.cfg.user, this.cfg.password);
        try {
            await web.getAura();
            await web.setAura({ enabled: '0' });
            // bis zu 20s warten bis aurad nicht mehr antwortet
            for (let i = 0; i < 20; i++) {
                let alive = true;
                try {
                    await this.soap('GetListInfo', {});
                } catch {
                    alive = false;
                }
                if (!alive) {
                    break;
                }
                await new Promise(r => this.adapter.setTimeout(r, 1000));
            }
            await new Promise(r => this.adapter.setTimeout(r, 2000));
            await web.setAura({ enabled: '1' });
            this.log('USB remote port enabled again');
        } finally {
            await web.logout();
        }
    }

    async start() {
        this.stopped = false;
        if (this.cfg.password && this.cfg.password.startsWith('$/')) {
            try {
                this.cfg.password = this.adapter.decrypt(this.cfg.password);
            } catch (e) {
                this.log(`decrypt(password) failed: ${e.message}`);
            }
        }
        // TCP server for local clients (e.g. Zigbee2MQTT) first
        this.tcpServer = net.createServer(sock => this.onClient(sock));
        await new Promise((res, rej) => {
            this.tcpServer.once('error', rej);
            this.tcpServer.listen(Number(this.cfg.listenPort) || 9100, '0.0.0.0', res);
        });
        this.log(`local TCP port ${Number(this.cfg.listenPort) || 9100} listening`);
        // register the used TCP port with the controller (js-controller >= 8), must never block startup
        try {
            const port = Number(this.cfg.listenPort) || 9100;
            if (
                this.adapter.supportsFeature &&
                this.adapter.supportsFeature('CONTROLLER_USED_RESOURCES') &&
                this.adapter.registerUsedResource
            ) {
                await this.adapter.registerUsedResource('tcpPort', { port, bind: '0.0.0.0' });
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
            try {
                await this.session();
            } catch (e) {
                if (!this.stopped) {
                    this.log(`session ended: ${e.message}`);
                }
            }
            // releases socket and timers if the session failed halfway
            this.teardown();
            if (!this.stopped) {
                this.adapter.setState('info.connection', false, true);
                this.adapter.setState('info.status', 'waiting for device...', true);
                await new Promise(r => {
                    this.reconnectTimer = this.adapter.setTimeout(r, 5000);
                });
            }
        }
    }

    async session() {
        if (this.vid === 0x0403 || (this.vid === 0x1a86 && (this.pid === 0x7523 || this.pid === 0x5523))) {
            this.adapter.setState('info.status', 'FTDI and CH34x adapters are not supported yet', true);
            throw new Error('FTDI and CH34x adapters are not supported yet');
        }
        let dev;
        try {
            dev = await this.findDevice();
        } catch (e) {
            // no SOAP answer: remote USB port switched off or aurad hung
            this.adapter.setState('info.status', `SOAP error: ${e.message}`, true);
            await this.restartAura(`aurad does not answer (${e.message.slice(0, 60)})`);
            throw e;
        }
        if (dev.notFound) {
            this.adapter.setState('info.status', 'USB device not found on box', true);
            throw new Error('device not offered');
        }
        if (dev.status !== '0') {
            const stealAfter = Number(this.cfg.stealAfter) || 0;
            const ourIp = await this.getOurIp();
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
            try {
                await this.soap('ConnectDevice', { NewDeviceHandle: dev.handle });
                this.handle = dev.handle;
                break;
            } catch (e) {
                if (attempt === 4) {
                    throw e;
                }
                this.log(
                    `ConnectDevice attempt ${attempt + 1} failed (${e.message.slice(0, 60)}), retry in ${(attempt + 1) * 2}s`,
                );
                await new Promise(r => this.adapter.setTimeout(r, (attempt + 1) * 2000));
            }
        }
        const ack = await Promise.race([
            ackP,
            new Promise((_, rej) => this.adapter.setTimeout(() => rej(new Error('HELLO-ACK timeout')), 10000)),
        ]);
        if (ack.status !== 0 || ack.raw.length < 36) {
            throw new Error(`unexpected hello ack (status=${ack.status}, len=${ack.raw.length})`);
        }
        const maxOut = Math.min(ack.raw.readUInt16LE(32) || 4096, 8192);
        this.maxCtrl = ack.raw.readUInt16LE(34) || 255;
        this.log(`AURA session established: handle ${dev.handle}, max_out=${maxOut}`);

        this.maxOut = maxOut;
        this.layout = await this.readLayout();
        await this.request(setConfig(TAG_SETUP + 1, 1), T_SET_CONFIG);
        await this.request(epReset(TAG_SETUP + 2, this.layout.pipeOut), T_EP_RESET);
        await this.request(epReset(TAG_SETUP + 3, this.layout.pipeIn), T_EP_RESET);
        await this.lineSetup();
        this.inErrors = [];
        this.outPending.clear();
        this.stats.sessions++;
        this.inPosted = 0;
        for (let i = 0; i < 4; i++) {
            this.postIn();
        }
        this.ready = true;
        this.adapter.setState('info.connection', true, true);
        this.adapter.setState(
            'info.status',
            `connected: ${dev.name || 'USB device'} (${this.cfg.vid}:${this.cfg.pid})`,
            true,
        );
        this.log(`Bridge ready on port ${Number(this.cfg.listenPort) || 9100}`);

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
        return chooseLayout(parseInt(this.cfg.vid, 16), cfg);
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
                const data = m.data;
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
        const { pipeIn, pipeOut, driver, ctrlIf } = this.layout;
        this.ready = false;
        await this.request(epAbort(TAG_SETUP + 8, pipeIn), T_EP_ABORT);
        await this.request(epAbort(TAG_SETUP + 9, pipeOut), T_EP_ABORT);
        if (driver === 'cp210x') {
            await this.ctrl(0x41, CP_SET_MHS, 0x0300, ctrlIf);
            await this.ctrl(0x41, CP_IFC_ENABLE, 0, ctrlIf);
        }
        if (this.sock) {
            await this.soap('DisconnectDevice', { NewDeviceHandle: this.handle });
        }
    }

    async stop() {
        this.stopped = true;
        if (this.ready) {
            // js-controller kills slow unloads, so give up after 3 s
            await Promise.race([
                this.release().catch(e => this.log(`release failed: ${e.message}`)),
                new Promise(r => this.adapter.setTimeout(r, 3000)),
            ]);
        }
        if (this.reconnectTimer) {
            this.adapter.clearTimeout(this.reconnectTimer);
        }
        this.teardown();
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
                bridge = new AuraBridge(adapter, adapter.config);
                bridge.start().catch(e => adapter.log.error(`start error: ${e.message}`));
            },
            unload: callback => {
                Promise.resolve(bridge && bridge.stop()).finally(callback);
            },
        }),
    );
}

if (require.main !== module) {
    module.exports = startAdapter;
    module.exports.internals = { chooseLayout, AuraBridge };
} else {
    startAdapter();
}
