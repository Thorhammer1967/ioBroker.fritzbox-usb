/* global describe, it */
const assert = require('node:assert');
const Module = require('node:module');

// adapter-core exits without a js-controller, the tested functions do not need it
const load = Module._load;
Module._load = (request, ...args) => (request === '@iobroker/adapter-core' ? {} : load(request, ...args));
const { chooseLayout, AuraBridge, FritzWeb, selectedDevice, ftdiBaud, ftdiPayload, ch34xDivisor } =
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
