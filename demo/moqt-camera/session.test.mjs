import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { readFile } from 'node:fs/promises';
import { setImmediate as nextTurn } from 'node:timers/promises';
import test from 'node:test';
import vm from 'node:vm';
import * as packet from './src/packet.mjs';

function signal() {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
}

async function camera() {
    const elements = new Map(), timers = new Map();
    const transports = [], sessions = [], encoders = [];
    const track = { stop() {}, getSettings: () => ({}), label: 'test' };
    function element(id) {
        if (!elements.has(id)) elements.set(id, {
            classList: { add() {} }, getContext: () => ({}), play() {},
            addEventListener(event, callback) { this[event] = callback; },
        });
        return elements.get(id);
    }
    class Transport extends EventEmitter {
        constructor() { super(); transports.push(this); }
        connect() {}
        close() { this.emit('closed', { closeCode: 0 }); }
    }
    class Session extends EventEmitter {
        constructor(transport) {
            super(); this.transport = transport; this.draft = 'draft-22';
            sessions.push(this);
        }
        setup() {}
        publish() { return 1; }
        subscribe() { return 2; }
        unsubscribe() {}
        close() { this.transport.close(); }
    }
    class Codec {
        configure() { this.state = 'configured'; }
        reset() { this.state = 'unconfigured'; }
        close() { this.state = 'closed'; }
        flush() {}
    }
    class Encoder extends Codec {
        constructor(callbacks) { super(); encoders.push(callbacks); }
        static isConfigSupported() { return { supported: true }; }
    }
    const window = { addEventListener() {} };
    const context = vm.createContext({
        window, document: { getElementById: element, createElement: element },
        location: { hostname: 'localhost', search: '' }, URL, URLSearchParams,
        navigator: { mediaDevices: { getUserMedia: () => ({
            getVideoTracks: () => [track], getTracks: () => [track], getAudioTracks: () => [],
        }) } },
        WebTransport: Transport, VideoEncoder: Encoder, VideoDecoder: Codec,
        structuredClone, performance, crypto: globalThis.crypto,
        setInterval() {}, clearInterval() {}, clearTimeout: id => timers.delete(id),
        setTimeout(fn, ms) { timers.set(fn, ms); return fn; },
    });
    const modules = {
        '@moq-web/core': { DEFAULT_DRAFT: 'draft-22', MOQTransport: Transport,
            Logger: { setLevel() {} }, LogLevel: { WARN: 1 } },
        '@moq-web/session': { MOQTSession: Session }, './packet.mjs': packet,
    };
    const main = new vm.SourceTextModule(
        await readFile(new URL('./src/main.js', import.meta.url), 'utf8'), { context });
    await main.link(name => new vm.SyntheticModule(Object.keys(modules[name]), function () {
        for (const [key, value] of Object.entries(modules[name])) this.setExport(key, value);
    }, { context }));
    await main.evaluate();
    const click = id => element(id).click();
    await click('start');
    assert.equal(window.cameraProbe.progress().state, 'publishing');
    return { click, element, probe: window.cameraProbe, sessions, transports,
        frame() { encoders.at(-1).output({ type: 'key', timestamp: 1, byteLength: 1,
            copyTo(data) { data[0] = 42; } }); },
        expire(ms) {
            const entry = [...timers].find(([, duration]) => duration === ms);
            assert.ok(entry, 'expected pending timeout of ' + ms + ' ms');
            timers.delete(entry[0]); entry[0]();
        },
    };
}

test('a timed-out send and late transport events stay with their original run', async () => {
    const c = await camera();
    const entered = signal(), sent = signal();
    c.sessions[0].sendObject = () => { entered.resolve(); return sent.promise; };
    c.frame();
    await entered.promise;
    const stopping = c.click('stop');
    await nextTurn();
    c.expire(6000);
    await stopping;
    assert.deepEqual(c.probe.snapshot().errors, ['Send queue timed out']);
    await c.click('start');
    sent.resolve();
    c.transports[0].emit('closed', { closeCode: 99 });
    c.sessions[1].emit('error', new Error('obsolete subscriber'));
    await nextTurn();
    const stats = c.probe.snapshot();
    assert.equal(stats.sent, 0);
    assert.equal(stats.closeCode, null);
    assert.deepEqual(stats.errors, []);
    await c.click('subscribe');
    assert.equal(c.probe.progress().paused, true);
    await c.click('subscribe');
    assert.equal(c.probe.progress().paused, false);
    await c.click('stop');
    assert.equal(c.probe.progress().state, 'stopped');
});

test('a rejected send closes without waiting for an impossible echo', async () => {
    const c = await camera();
    const sent = signal();
    c.sessions[0].sendObject = () => { sent.resolve(); throw new Error('send rejected'); };
    c.frame();
    await sent.promise;
    await nextTurn();
    const stats = c.probe.snapshot();
    assert.deepEqual(stats.errors, ['send rejected']);
    assert.equal(stats.closeCode, 0);
    assert.equal(stats.sent, 0);
    assert.equal(c.element('start').disabled, false);
});

test('a stalled unsubscribe reports pause failure and preserves the confirmed state', async () => {
    const c = await camera();
    const entered = signal();
    c.sessions[1].unsubscribe = () => { entered.resolve(); return new Promise(() => {}); };
    const pausing = c.click('subscribe');
    await entered.promise;
    c.expire(6000);
    await pausing;
    await nextTurn();
    assert.deepEqual(c.probe.snapshot().errors, ['Unsubscribe timed out']);
    assert.equal(c.probe.progress().paused, false);
    assert.equal(c.element('subscribe-result').textContent, 'Pause failed.');
    assert.equal(c.element('start').disabled, false);
});
