'use strict';

importScripts('./wasm_exec.js');

const go = new Go();
let wasmReady = false;
let pendingRequest = null;

function handleSanitize(req) {
  try {
    const raw = globalThis.sanitizeHTML(req.input);
    const data = JSON.parse(raw);
    if (data && data.Error) {
      self.postMessage({ type: 'error', id: req.id, error: data.Error });
      return;
    }
    self.postMessage({ type: 'result', id: req.id, data });
  } catch (err) {
    self.postMessage({
      type: 'error',
      id: req.id,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

self.onWasmReady = () => {
  wasmReady = true;
  self.postMessage({ type: 'ready' });
  if (pendingRequest !== null) {
    const req = pendingRequest;
    pendingRequest = null;
    handleSanitize(req);
  }
};

self.onmessage = (event) => {
  const msg = event.data;
  if (!msg || msg.type !== 'sanitize') {
    return;
  }
  if (!wasmReady) {
    pendingRequest = msg;
    return;
  }
  handleSanitize(msg);
};

async function init() {
  try {
    const response = await fetch('./playground.wasm');
    if (!response.ok) {
      throw new Error(`Failed to fetch playground.wasm (${response.status})`);
    }

    let result;
    const contentType = response.headers.get('Content-Type') || '';
    if (
      typeof WebAssembly.instantiateStreaming === 'function' &&
      contentType.includes('application/wasm')
    ) {
      result = await WebAssembly.instantiateStreaming(response, go.importObject);
    } else {
      const bytes = await response.arrayBuffer();
      result = await WebAssembly.instantiate(bytes, go.importObject);
    }

    go.run(result.instance).catch((err) => {
      wasmReady = false;
      self.postMessage({
        type: 'init-error',
        error: err instanceof Error ? err.message : String(err),
      });
    });
  } catch (err) {
    self.postMessage({
      type: 'init-error',
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

init();
