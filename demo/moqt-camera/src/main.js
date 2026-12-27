import { DEFAULT_DRAFT, MOQTransport, Logger, LogLevel } from '@moq-web/core';
import { MOQTSession } from '@moq-web/session';
import { packFrame, unpackFrame } from './packet.mjs';

Logger.setLevel(LogLevel.WARN);
const $ = id => document.getElementById(id);
const WIDTH = 640, HEIGHT = 360, FPS = 15;
const CODEC = 'vp8';
let stream, transport, session, encoder, decoder, captureTimer, paintTimer;
let subscriberTransport, subscriber, subscriberClose, subscriptionId;
let receiveQueue = Promise.resolve(), paused = false, changing = false;
let run, sendQueue = Promise.resolve(), closePromise;
let active = false, closing = false, busy = false;
let forwarding = true;
let alias, namespace, group, objectId, captureCount = 0, stats;
const captureCanvas = document.createElement('canvas');
captureCanvas.width = WIDTH;
captureCanvas.height = HEIGHT;
const captureContext = captureCanvas.getContext('2d');
const decodeContext = $('decoded').getContext('2d');

function resetStats() {
    stats = { runId: Date.now().toString(36), startedAt: null, stoppedAt: null,
        state: 'idle', source: $('source').value, codec: CODEC, draft: DEFAULT_DRAFT,
        width: WIDTH, height: HEIGHT, fps: FPS, encoded: 0, decoded: 0,
        sent: 0, bytes: 0, dropped: 0, errors: [], closeCode: null,
        subscriberCloseCode: null, received: 0, receivedBytes: 0,
        matched: 0, captureTicks: 0, paused: false, latencyMs: 0,
        subscribe: null, objects: [], events: [] };
    namespace = ['xquic', 'camera', stats.runId];
    group = Date.now();
    objectId = 0;
    captureCount = 0;
    run = { pending: 0, echoes: new Map() };
    sendQueue = Promise.resolve();
    receiveQueue = Promise.resolve();
    paused = changing = false;
    forwarding = true;
    $('log').textContent = '';
    $('track').textContent = `${WIDTH} × ${HEIGHT} · ${FPS} fps · ${CODEC.toUpperCase()} · No audio`;
    const labels = { tls: 'WebTransport / certificate: awaiting connection',
        setup: 'MoQT SETUP: pending', publish: 'PUBLISH / REQUEST_OK: pending',
        subscribe: 'SUBSCRIBE / playback: pending', close: 'Normal close: pending' };
    for (const id of ['tls', 'setup', 'publish', 'subscribe', 'close']) {
        $('check-' + id).className = '';
        $('check-' + id).textContent = labels[id];
    }
    $('subscribe').textContent = 'Pause subscription';
    $('subscribe-result').textContent =
        'The player decodes video Objects received by an independent subscriber.';
}

function log(message) {
    const event = { at: new Date().toISOString(), message };
    stats.events.push(event);
    stats.events = stats.events.slice(-80);
    $('log').textContent = stats.events.map(e =>
        `${e.at.slice(11, 23)}  ${e.message}`).join('\n');
    $('log').scrollTop = $('log').scrollHeight;
}

function step(name, message, ok = true) {
    $('check-' + name).textContent = message;
    $('check-' + name).className = ok ? 'ok' : 'error';
    log(message);
}

function state(name, label) {
    stats.state = name;
    $('state').textContent = label;
    $('state').className = 'pill';
    if (name === 'failed') $('state').classList.add('error');
    if (name === 'publishing' || name === 'stopped') $('state').classList.add('ok');
}

function controls() {
    $('start').disabled = busy || active || closing || changing;
    $('stop').disabled = !active || closing;
    $('source').disabled = busy || active || closing;
    $('relay').disabled = busy || active || closing;
    $('subscribe').disabled = !active || closing || changing;
}

function timeout(promise, ms, label) {
    let timer;
    return Promise.race([promise, new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(label + ' timed out')), ms);
    })]).finally(() => clearTimeout(timer));
}

function releaseCapture() {
    clearInterval(captureTimer);
    clearInterval(paintTimer);
    stream?.getTracks().forEach(track => track.stop());
    stream = undefined;
    $('preview').srcObject = null;
}

function syntheticStream() {
    const canvas = document.createElement('canvas');
    canvas.width = WIDTH;
    canvas.height = HEIGHT;
    const ctx = canvas.getContext('2d');
    let frame = 0;
    function paint() {
        const x = frame++ * 5 % WIDTH;
        ctx.fillStyle = '#172e47';
        ctx.fillRect(0, 0, WIDTH, HEIGHT);
        ctx.fillStyle = '#42c6ac';
        ctx.fillRect(x - 80, 70, 120, 150);
        ctx.fillStyle = 'white';
        ctx.font = '28px monospace';
        ctx.fillText('XQUIC CAMERA TEST', 28, 40);
        ctx.font = '20px monospace';
        ctx.fillText(new Date().toISOString().slice(11, 23), 28, 320);
    }
    paint();
    paintTimer = setInterval(paint, 1000 / FPS);
    return canvas.captureStream(FPS);
}

function failure(error) {
    const message = error?.message || String(error);
    if (!stats.errors.includes(message)) stats.errors.push(message);
    log('Error: ' + message);
    state('failed', 'Failed · See session log');
    releaseCapture();
    if (active && !closing) void stop();
}

function forCurrentRun(callback) {
    const owner = run;
    return (...args) => {
        if (owner === run) return callback(...args);
    };
}

async function start() {
    if (busy || active || closing) return;
    resetStats();
    const owner = run;
    busy = true;
    controls();
    try {
        const url = new URL($('relay').value);
        if (url.protocol !== 'https:') throw new Error('Relay URL must use HTTPS');
        stats.relay = url.href;
        if (!globalThis.WebTransport || !globalThis.VideoEncoder
            || !globalThis.VideoDecoder) throw new Error('Browser requires WT / WebCodecs support');
        state('capture', 'Waiting for camera permission');
        stream = $('source').value === 'test' ? syntheticStream()
            : await navigator.mediaDevices.getUserMedia({ audio: false,
                video: { width: { ideal: WIDTH }, height: { ideal: HEIGHT },
                    frameRate: { ideal: FPS, max: FPS } } });
        const track = stream.getVideoTracks()[0];
        stats.device = track.label;
        stats.audioTracks = stream.getAudioTracks().length;
        stats.cameraSettings = track.getSettings();
        $('device').textContent = track.label || 'Video source ready';
        $('preview').srcObject = stream;
        await $('preview').play();
        const config = { codec: CODEC, width: WIDTH, height: HEIGHT,
            bitrate: 400000, framerate: FPS, latencyMode: 'realtime' };
        if (!(await VideoEncoder.isConfigSupported(config)).supported) {
            throw new Error('This Chrome does not support VP8 encoding');
        }
        state('connecting', 'Connecting to Relay');
        transport = new MOQTransport({ draft: DEFAULT_DRAFT, connectionTimeout: 8000 });
        closePromise = new Promise(resolve => transport.on('closed', info => {
            resolve(info);
            if (owner !== run) return;
            stats.closeCode = info.closeCode;
            log(`WebTransport closed: code=${info.closeCode} ${info.reason || ''}`);
            if (active && !closing) failure(new Error('Relay closed the session unexpectedly'));
        }));
        await transport.connect(url.href);
        step('tls', 'WebTransport connected · Certificate validated by Chrome');
        session = new MOQTSession(transport);
        const sessionError = forCurrentRun(e => { if (active && !closing) failure(e); });
        session.on('error', sessionError);
        session.on('forward-state-change', forCurrentRun(({ forward }) => {
            forwarding = forward !== 0;
            if (forwarding) captureCount = 0;
        }));
        await timeout(session.setup(), 8000, 'MoQT SETUP');
        if (session.draft !== DEFAULT_DRAFT) throw new Error('MoQT draft version mismatch');
        step('setup', `MoQT ${DEFAULT_DRAFT} SETUP succeeded`);
        alias = await timeout(session.publish(namespace, 'vp8', {
            deliveryMode: 'stream', priority: 128, skipForwardWait: true,
        }), 8000, 'PUBLISH');
        step('publish', `PUBLISH accepted · REQUEST_OK · alias=${alias}`);
        $('track').textContent = namespace.join('/') + '/vp8';
        decoder = new VideoDecoder({ output: frame => {
            if (owner === run) {
                decodeContext.drawImage(frame, 0, 0, WIDTH, HEIGHT);
                stats.decoded++;
            }
            frame.close();
        }, error: forCurrentRun(failure) });
        decoder.configure({ codec: CODEC, codedWidth: WIDTH, codedHeight: HEIGHT });
        subscriberTransport = new MOQTransport({ draft: DEFAULT_DRAFT,
            connectionTimeout: 8000 });
        subscriberClose = new Promise(resolve =>
            subscriberTransport.on('closed', info => {
                resolve(info);
                if (owner !== run) return;
                stats.subscriberCloseCode = info.closeCode;
                log(`Subscriber closed: code=${info.closeCode}`);
                if (active && !closing) failure(new Error('Subscriber session closed unexpectedly'));
            }));
        await subscriberTransport.connect(url.href);
        subscriber = new MOQTSession(subscriberTransport);
        subscriber.on('error', sessionError);
        await timeout(subscriber.setup(), 8000, 'Subscriber SETUP');
        subscriptionId = await timeout(subscriber.subscribe(namespace, 'vp8',
            {}, forCurrentRun(receiveFrame)), 8000, 'SUBSCRIBE');
        stats.subscribe = { status: 'accepted', subscriptionId };
        step('subscribe', 'SUBSCRIBE_OK · Waiting for Relay video');
        encoder = new VideoEncoder({ output: forCurrentRun(queueChunk),
            error: forCurrentRun(failure) });
        encoder.configure(config);
        stats.startedAt = new Date().toISOString();
        const clockStart = performance.now();
        active = true;
        state('publishing', 'Publishing video');
        captureTimer = setInterval(() => {
            if (!active || closing || $('preview').readyState < 2) return;
            stats.captureTicks++;
            if (paused || !forwarding) return;
            if (owner.pending >= 8 || encoder.encodeQueueSize >= 2) {
                stats.dropped++;
                return;
            }
            captureContext.drawImage($('preview'), 0, 0, WIDTH, HEIGHT);
            const frame = new VideoFrame(captureCanvas, {
                timestamp: Math.round((performance.now() - clockStart) * 1000),
                duration: Math.round(1000000 / FPS),
            });
            encoder.encode(frame, { keyFrame: captureCount++ % (FPS * 2) === 0 });
            frame.close();
        }, 1000 / FPS);
        log('Capture → Publisher → Relay → Independent subscriber → Player');
    } catch (error) {
        failure(error);
        run = null;
        try { await subscriber?.close(); } catch {}
        try { await subscriberTransport?.close(); } catch {}
        try { await session?.close(); } catch {}
        try { await transport?.close(); } catch {}
        if (encoder?.state === 'configured') encoder.close();
        if (decoder?.state === 'configured') decoder.close();
        session = transport = encoder = decoder = undefined;
        subscriber = subscriberTransport = undefined;
    } finally {
        busy = false;
        controls();
        renderStats();
    }
}

function queueChunk(chunk) {
    const owner = run;
    const data = packFrame(chunk, WIDTH, HEIGHT);
    stats.encoded++;
    if (chunk.type === 'key') { group++; objectId = 0; }
    const metadata = { groupId: group, objectId: objectId++, type: 'video',
        isKeyframe: chunk.type === 'key', timestamp: chunk.timestamp };
    owner.pending++;
    sendQueue = sendQueue.then(async () => {
        if (owner !== run) return;
        const hash = await digest(data);
        if (owner !== run) return;
        const key = metadata.groupId + '/' + metadata.objectId;
        if (owner.echoes.size >= 300) throw new Error('Relay echo backlog limit exceeded');
        owner.echoes.set(key, { hash, at: performance.now() });
        try {
            await session.sendObject(alias, data, metadata);
        } catch (error) {
            owner.echoes.delete(key);
            throw error;
        }
        if (owner !== run) return;
        stats.sent++;
        stats.bytes += data.length;
        if (stats.objects.length < 600) stats.objects.push({
            group: metadata.groupId, object: metadata.objectId, size: data.length,
            key: chunk.type === 'key', timestamp: chunk.timestamp,
            hash,
        });
    }).catch(forCurrentRun(failure)).finally(() => owner.pending--);
}

async function digest(data) {
    const hash = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(hash), b =>
        b.toString(16).padStart(2, '0')).join('');
}

function receiveFrame(bytes, groupId, objectId) {
    const owner = run;
    const data = bytes.slice();
    receiveQueue = receiveQueue.then(async () => {
        const key = groupId + '/' + objectId;
        if (owner !== run) return;
        const expected = owner.echoes.get(key);
        const hash = await digest(data);
        if (owner !== run) return;
        if (!expected || expected.hash !== hash) {
            throw new Error('Relay Object identity or SHA-256 mismatch');
        }
        owner.echoes.delete(key);
        stats.received++;
        stats.receivedBytes += data.length;
        stats.matched++;
        stats.latencyMs = Math.round(performance.now() - expected.at);
        if (!paused) {
            const frame = unpackFrame(data);
            decoder.decode(new EncodedVideoChunk(frame));
        }
        if (stats.received === 1) step('subscribe', 'Playing video received from Relay');
    }).catch(forCurrentRun(failure));
}

async function drainEcho() {
    const owner = run;
    const deadline = performance.now() + 6000;
    while (owner === run && owner.echoes.size) {
        if (performance.now() >= deadline) throw new Error('Waiting for Relay echo timed out');
        await new Promise(resolve => setTimeout(resolve, 20));
    }
    if (owner === run) await receiveQueue;
}

async function stop() {
    if (closing || (!active && !session)) return;
    closing = true;
    releaseCapture();
    controls();
    try {
        if (encoder?.state === 'configured') await timeout(encoder.flush(), 6000, 'Encoder flush');
        await timeout(sendQueue, 6000, 'Send queue');
        await drainEcho();
        if (decoder?.state === 'configured') await timeout(decoder.flush(), 6000, 'Decoder flush');
        await timeout(subscriber.close(), 6000, 'Subscriber session close');
        const subInfo = await timeout(subscriberClose, 6000, 'Subscriber WT close');
        await timeout(session.close(), 6000, 'MoQT close');
        const info = await timeout(closePromise, 6000, 'WT close');
        const ok = info.closeCode === 0 && subInfo.closeCode === 0;
        step('close', `WT closed: publisher=${info.closeCode} subscriber=${subInfo.closeCode}`, ok);
        if (!ok) throw new Error('Unexpected WT close code');
        stats.stoppedAt = new Date().toISOString();
        if (!stats.errors.length) state('stopped', 'Stopped normally');
    } catch (error) {
        failure(error);
    } finally {
        run = null;
        try { await subscriberTransport?.close(); } catch {}
        try { await transport?.close(); } catch {}
        if (encoder?.state === 'configured') encoder.close();
        if (decoder?.state === 'configured') decoder.close();
        active = closing = changing = false;
        session = transport = encoder = decoder = undefined;
        subscriber = subscriberTransport = undefined;
        controls();
        renderStats();
    }
}

async function toggleSubscribe() {
    if (changing || closing || !active) return;
    changing = true;
    const owner = run;
    const reader = subscriber, player = decoder;
    controls();
    try {
        if (!paused) {
            paused = true;
            await timeout(encoder.flush(), 6000, 'Encoder flush');
            if (owner !== run || closing) return;
            await timeout(sendQueue, 6000, 'Send queue');
            if (owner !== run || closing) return;
            await drainEcho();
            if (owner !== run || closing) return;
            await timeout(reader.unsubscribe(subscriptionId), 6000, 'Unsubscribe');
            if (owner !== run || closing) return;
            await timeout(player.flush(), 6000, 'Decoder flush');
            if (owner !== run || closing) return;
            player.reset();
            player.configure({ codec: CODEC, codedWidth: WIDTH, codedHeight: HEIGHT });
            stats.paused = true;
            $('subscribe').textContent = 'Resume subscription';
            $('subscribe-result').textContent =
                'Subscription paused; capture preview continues and the player is frozen.';
            log('Unsubscribed; player paused');
        } else {
            const id = await timeout(subscriber.subscribe(namespace, 'vp8',
                {}, forCurrentRun(receiveFrame)), 8000, 'Resume subscription');
            if (owner !== run || closing) return;
            subscriptionId = id;
            captureCount = 0;
            paused = false;
            stats.paused = false;
            $('subscribe').textContent = 'Pause subscription';
            $('subscribe-result').textContent =
                'Subscription resumed; waiting for a new keyframe.';
            log('New SUBSCRIBE_OK; resuming Relay video');
        }
    } catch (error) {
        if (owner !== run || closing) return;
        paused = stats.paused;
        $('subscribe-result').textContent = paused ? 'Resume failed.' : 'Pause failed.';
        failure(error);
    } finally {
        if (owner === run) {
            changing = false;
            controls();
        }
    }
}

function renderStats() {
    const end = stats.stoppedAt ? Date.parse(stats.stoppedAt) : Date.now();
    const seconds = stats.startedAt ? Math.max((end - Date.parse(stats.startedAt)) / 1000, .1) : 1;
    $('sent').textContent = stats.sent.toLocaleString();
    $('bytes').textContent = (stats.bytes / 1024).toFixed(1) + ' KB';
    $('frames').textContent = stats.encoded + ' / ' + stats.decoded;
    $('received').textContent = stats.received;
    $('matched').textContent = stats.matched;
    $('latency').textContent = stats.latencyMs + ' ms';
    $('rate').textContent = Math.round(stats.bytes * 8 / seconds / 1000) + ' kbps';
    $('dropped').textContent = stats.dropped;
}

$('start').addEventListener('click', start);
$('stop').addEventListener('click', stop);
$('subscribe').addEventListener('click', toggleSubscribe);
$('export').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(stats, null, 2)], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'camera-' + stats.runId + '.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});
window.addEventListener('pagehide', () => {
    releaseCapture();
    void transport?.close();
    void subscriberTransport?.close();
});
window.cameraProbe = { snapshot: () => structuredClone(stats),
    progress: () => ({ state: stats.state, decoded: stats.decoded,
        paused: stats.paused, captureTicks: stats.captureTicks }),
    tracks: () => stream?.getTracks().map(t => ({ kind: t.kind, state: t.readyState })) || [] };
resetStats();
const query = new URLSearchParams(location.search);
$('relay').value = query.get('relay') ||
    (typeof __DEFAULT_RELAY_URL__ === 'string' ? __DEFAULT_RELAY_URL__ : '') ||
    'https://' + location.hostname + '/moqt';
setInterval(renderStats, 500);
