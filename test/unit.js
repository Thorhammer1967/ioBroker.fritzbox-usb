/* global describe, it */
const assert = require('node:assert');
const http = require('node:http');
const { EventEmitter } = require('node:events');
const Module = require('node:module');

// adapter-core exits without a js-controller, the tested functions do not need it
const load = Module._load;
Module._load = (request, ...args) => (request === '@iobroker/adapter-core' ? {} : load(request, ...args));
const { chooseLayout, AuraBridge, FritzWeb, selectedDevice, testLogin, ftdiBaud, ftdiPayload, ch34xDivisor } =
    require('../main').internals;
Module._load = load;

const itf = (num, cls, sub = 0) => [9, 4, num, 0, 2, cls, sub, 0, 0];
const ep = (addr, attr = 2) => [7, 5, addr, attr, 64, 0, 0];
const config = (...parts) => Buffer.from([9, 2, 0, 0, 1, 1, 0, 0x80, 50, ...parts.flat()]);

describe('chooseLayout', () => {
    it('finds the CP210x bulk pair', () => {
        const layout = chooseLayout(0x10c4, config(itf(0, 0xff), ep(0x82), ep(0x02)));
        assert.deepStrictEqual(layout, { driver: 'cp210x', ctrlIf: 0, pipeOut: 0x22, pipeIn: 0xa2 });
    });
    it('uses the communication interface for CDC ACM control requests', () => {
        const cfg = config(itf(0, 0x02, 0x02), ep(0x83, 3), itf(1, 0x0a), ep(0x01), ep(0x81));
        assert.deepStrictEqual(chooseLayout(0x303a, cfg), {
            driver: 'cdc-acm',
            ctrlIf: 0,
            pipeOut: 0x21,
            pipeIn: 0xa1,
        });
    });
    it('picks the FTDI and CH34x drivers', () => {
        const cfg = config(itf(0, 0xff), ep(0x81), ep(0x02));
        assert.strictEqual(chooseLayout(0x0403, cfg).driver, 'ftdi');
        assert.strictEqual(chooseLayout(0x0403, cfg).maxpIn, 64);
        assert.strictEqual(chooseLayout(0x1a86, cfg).driver, 'ch34x');
    });
    it('rejects devices without bulk endpoints', () => {
        assert.throws(() => chooseLayout(0x10c4, config(itf(0, 0xff), ep(0x81, 3))), /no interface/);
    });
});

describe('CP210x line setup', () => {
    it('enables the UART, sets baud and 8N1, then DTR/RTS', async () => {
        const bridge = new AuraBridge({}, { vid: '10c4', pid: 'ea60', baud: 115200 });
        bridge.layout = { driver: 'cp210x', ctrlIf: 0 };
        const calls = [];
        bridge.ctrl = async (type, req, value, index, length, data) => {
            calls.push([req, value, data]);
            // GET_FLOW answer with hardware handshake switched on
            return req === 0x14 ? Buffer.from('09000000400000008000000080000000', 'hex') : Buffer.alloc(0);
        };
        await bridge.lineSetup();
        assert.deepStrictEqual(
            calls.map(c => c[0]),
            [0x00, 0x1e, 0x03, 0x14, 0x13, 0x07],
        );
        assert.strictEqual(calls[1][2].readUInt32LE(0), 115200);
        assert.strictEqual(calls[2][1], 0x0800);
        assert.strictEqual(calls[4][2].readUInt32LE(0) & 0x08, 0, 'CTS handshake off');
        assert.strictEqual(calls[5][1], 0x0303);
    });
});

describe('selectedDevice', () => {
    it('keeps colons in the serial and falls back to the manual fields', () => {
        const picked = selectedDevice({ device: '303a:1001:00:11:22', vid: 'x' });
        assert.deepStrictEqual([picked.vid, picked.pid, picked.serial], ['303a', '1001', '00:11:22']);
        assert.strictEqual(selectedDevice({ device: '', vid: '10c4' }).vid, '10c4');
    });
});

describe('restartAura', () => {
    const run = async enabled => {
        const puts = [];
        const original = Object.getOwnPropertyDescriptors(FritzWeb.prototype);
        const methods = {
            getAura: async () => ({ enabled, aura4printer: '1', aura4storage: '0' }),
            setAura: async fields => puts.push(fields),
            logout: async () => {},
        };
        for (const [name, fn] of Object.entries(methods)) {
            Object.defineProperty(FritzWeb.prototype, name, { value: fn, configurable: true, writable: true });
        }
        const adapter = {
            log: { info() {}, debug() {} },
            setState() {},
            setTimeout: fn => fn(),
            delay: async () => {},
        };
        const bridge = new AuraBridge(adapter, { vid: '10c4', pid: 'ea60' });
        bridge.soap = async () => {
            throw new Error('down');
        };
        bridge.findDevice = async () => ({ status: '0' });
        await bridge.restartAura('test');
        for (const name of Object.keys(methods)) {
            Object.defineProperty(FritzWeb.prototype, name, original[name]);
        }
        return puts;
    };
    it('leaves a port switched off by the user alone', async () => {
        assert.deepStrictEqual(await run('0'), []);
    });
    it('toggles the port and keeps printer and storage', async () => {
        assert.deepStrictEqual(await run('1'), [
            { enabled: '0' },
            { enabled: '1', aura4other: '1', aura4printer: '1', aura4storage: '0' },
        ]);
    });
});

describe('FTDI and CH34x line speed', () => {
    it('encodes 115200 baud', () => {
        assert.deepStrictEqual(ftdiBaud(115200, 0x0600, 1, 0), [0x001a, 0]);
        assert.strictEqual(ch34xDivisor(115200), 0xcc03);
    });
    it('strips the FTDI status bytes across split transfers', () => {
        const packet = text => Buffer.concat([Buffer.from([0x31, 0x60]), Buffer.from(text)]);
        const transfer = Buffer.concat([packet('a'.repeat(62)), packet('bc')]);
        const parts = [ftdiPayload(transfer.subarray(0, 65), 0, 64), ftdiPayload(transfer.subarray(65), 65, 64)];
        assert.strictEqual(Buffer.concat(parts).toString(), `${'a'.repeat(62)}bc`);
    });
});

// runs fn with http.request answering every request from reply(), no network involved
async function withHttp(reply, fn) {
    const original = http.request;
    let count = 0;
    http.request = (opts, cb) => {
        const req = new EventEmitter();
        req.setTimeout = () => {};
        req.end = () =>
            setImmediate(() => {
                // breaks an endless retry loop, so that the test fails instead of hanging
                if (++count > 10) {
                    return req.emit('error', new Error('request loop'));
                }
                const { status, wa, body = '' } = reply(count);
                const res = Object.assign(new EventEmitter(), {
                    statusCode: status,
                    headers: { 'www-authenticate': wa },
                });
                cb(res);
                res.emit('data', body);
                res.emit('end');
            });
        return req;
    };
    try {
        await fn();
    } finally {
        http.request = original;
    }
    return count;
}

describe('SOAP login', () => {
    const challenge = 'Digest realm="r", nonce="n"';
    const login = { box: 'box', user: 'u', password: 'wrong' };

    it('gives up on a wrong password and answers the login test', async () => {
        const count = await withHttp(
            () => ({ status: 401, wa: challenge }),
            async () => assert.match((await testLogin(login)).error, /login rejected/),
        );
        assert.strictEqual(count, 2);
    });
    it('retries a stale nonce only once', async () => {
        const count = await withHttp(
            () => ({ status: 401, wa: `${challenge}, stale=true` }),
            async () => assert.match((await testLogin(login)).error, /login rejected/),
        );
        assert.strictEqual(count, 3);
    });
    it('treats a SOAP fault as a refused ConnectDevice', async () => {
        const bridge = new AuraBridge({ log: { debug() {} } }, {});
        await withHttp(
            () => ({ status: 500, body: '<s:Fault></s:Fault>' }),
            async () => {
                await assert.rejects(bridge.soap('ConnectDevice', { NewDeviceHandle: '1' }), /SOAP fault/);
                assert.deepStrictEqual(await bridge.soap('GetListInfo', {}), { _fault: 'GetListInfo' });
            },
        );
    });
});

describe('byte counters', () => {
    it('throttles rx and tx separately and writes the last value', () => {
        const writes = [];
        const timers = [];
        const adapter = { setState: (id, val) => writes.push([id, val]), setTimeout: fn => timers.push(fn) };
        const bridge = new AuraBridge(adapter, {});
        for (const value of [1, 2, 3]) {
            bridge.stats.rx = bridge.stats.tx = value;
            bridge.flushStats('info.rxBytes', 'rx');
            bridge.flushStats('info.txBytes', 'tx');
        }
        timers.forEach(fn => fn());
        assert.deepStrictEqual(writes, [
            ['info.rxBytes', 1],
            ['info.txBytes', 1],
            ['info.rxBytes', 3],
            ['info.txBytes', 3],
        ]);
    });
});

describe('config values', () => {
    it('keeps port and restart interval in range', () => {
        const get = (listenPort, restartMinInterval) => {
            const { cfg } = new AuraBridge({}, { listenPort, restartMinInterval });
            return [cfg.listenPort, cfg.restartMinInterval];
        };
        assert.deepStrictEqual(get(9200, 120), [9200, 120]);
        assert.deepStrictEqual(get(70000, -5), [9100, 10]);
        assert.deepStrictEqual(get(-1, 1e9), [9100, 3600]);
        assert.deepStrictEqual(get('', ''), [9100, 60]);
    });
});

const stubAdapter = (extra = {}) => {
    const states = {};
    const logs = [];
    const add = msg => logs.push(msg);
    return {
        states,
        logs,
        log: { info: add, warn: add, debug() {} },
        setState: (id, val) => (states[id] = val),
        setTimeout: fn => setImmediate(fn),
        clearTimeout() {},
        clearInterval() {},
        delay: async () => {},
        ...extra,
    };
};
const device = { handle: '1', status: '0' };

describe('stop during a session', () => {
    // a session against a fake data link; stop() is called while "during" is pending
    const run = async during => {
        const calls = [];
        const net = require('node:net');
        const original = net.createConnection;
        net.createConnection = () => {
            calls.push('createConnection');
            const sock = Object.assign(new EventEmitter(), {
                setNoDelay() {},
                write() {},
                destroy: () => calls.push('destroy'),
            });
            setImmediate(() => sock.emit('connect'));
            return sock;
        };
        const bridge = new AuraBridge(stubAdapter(), { vid: '10c4', pid: 'ea60' });
        let stopping;
        const stopAt = name => {
            if (name === during) {
                stopping = bridge.stop();
            }
        };
        bridge.findDevice = async () => {
            stopAt('findDevice');
            return device;
        };
        bridge.soap = async action => {
            calls.push(action);
            await null; // the request is under way
            stopAt(action);
        };
        try {
            await bridge.session();
            await stopping;
        } finally {
            net.createConnection = original;
        }
        return calls;
    };
    it('does not connect the device any more', async () => {
        assert.deepStrictEqual(await run('findDevice'), []);
    });
    it('releases a device whose ConnectDevice was under way, before dropping the link', async () => {
        assert.deepStrictEqual(await run('ConnectDevice'), [
            'createConnection',
            'ConnectDevice',
            'DisconnectDevice',
            'destroy',
        ]);
    });
});

describe('restart report', () => {
    it('counts and logs nothing while the USB remote port is switched off', async () => {
        const original = { getAura: FritzWeb.prototype.getAura, logout: FritzWeb.prototype.logout };
        FritzWeb.prototype.getAura = async () => ({ enabled: '0' });
        FritzWeb.prototype.logout = async () => {};
        const adapter = stubAdapter();
        const bridge = new AuraBridge(adapter, {});
        try {
            await bridge.restartAura('test');
            await bridge.restartAura('test');
        } finally {
            Object.assign(FritzWeb.prototype, original);
        }
        assert.strictEqual(bridge.restarts, 0);
        assert.strictEqual(adapter.states['info.restarts'], undefined);
        assert.deepStrictEqual(adapter.logs, []);
    });
});

describe('busy TCP port', () => {
    it('reports it in info.status and tries again', async () => {
        const net = require('node:net');
        const blocker = net.createServer();
        await new Promise(r => blocker.listen(0, '127.0.0.1', r));
        let status;
        const adapter = stubAdapter({
            setTimeout: fn => {
                status = adapter.states['info.status'];
                blocker.close(fn);
            },
        });
        const bridge = new AuraBridge(adapter, { listenPort: blocker.address().port, listenHost: '127.0.0.1' });
        bridge.connectLoop = () => {};
        await bridge.start();
        assert.match(status, /cannot open TCP port .*EADDRINUSE/);
        assert.strictEqual(bridge.tcpServer.listening, true);
        bridge.tcpServer.close();
    });
});

describe('vendor and product ID', () => {
    it('accepts a 0x prefix, spaces and a missing leading zero', async () => {
        const bridge = new AuraBridge({}, { vid: ' 0x403 ', pid: ' 0X6001 ' });
        bridge.soap = async action =>
            action === 'GetListInfo'
                ? { NewNumber: '1' }
                : { NewHardwareId: '0x0403;0x6001;0x0600', NewDeviceHandle: '7', NewStatus: '0' };
        assert.strictEqual((await bridge.findDevice()).handle, '7');
    });
});

describe('wrong password', () => {
    it('tries ConnectDevice once, then pauses long and says so', async () => {
        const net = require('node:net');
        const original = net.createConnection;
        net.createConnection = () => {
            const sock = Object.assign(new EventEmitter(), { setNoDelay() {}, write() {}, destroy() {} });
            setImmediate(() => sock.emit('connect'));
            return sock;
        };
        const pauses = [];
        let connects = 0;
        const adapter = stubAdapter({
            setTimeout: (fn, ms) => {
                if (ms > 10000) {
                    pauses.push(ms);
                    bridge.stopped = true;
                }
                setImmediate(fn);
            },
        });
        const bridge = new AuraBridge(adapter, {});
        bridge.findDevice = async () => device;
        bridge.soap = async () => {
            if (++connects > 1) {
                bridge.stopped = true;
            }
            throw new Error('ConnectDevice: HTTP 401 (login rejected, check username and password)');
        };
        try {
            await bridge.connectLoop();
        } finally {
            net.createConnection = original;
        }
        assert.strictEqual(connects, 1);
        assert.deepStrictEqual(pauses, [15 * 60000]);
        assert.match(adapter.states['info.status'], /login rejected/);
    });
});
