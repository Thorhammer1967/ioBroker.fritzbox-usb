/* global describe, it */
const assert = require('node:assert');
const Module = require('node:module');

// adapter-core exits without a js-controller, the tested functions do not need it
const load = Module._load;
Module._load = (request, ...args) => (request === '@iobroker/adapter-core' ? {} : load(request, ...args));
const { chooseLayout, AuraBridge } = require('../main').internals;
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
    it('rejects FTDI and devices without bulk endpoints', () => {
        assert.throws(() => chooseLayout(0x0403, config(itf(0, 0xff), ep(0x81), ep(0x02))), /not supported/);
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
