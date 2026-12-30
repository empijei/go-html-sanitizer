import { LitElement, html, css } from 'https://esm.run/lit@3.2.1';

const PLAYGROUND_MODE =
  document.querySelector('meta[name="playground-mode"]')?.content || 'wasm';

class MultiSanitizer extends LitElement {
  static styles = css`
    :host {
      --bg-panel: #fff;
      --bg-input: #f9f9f9;
      --bg-label: #333;
      --text-main: #000;
      --text-label: #fff;
      --border-color: #ddd;
      --border-preview: #eee;

      display: flex;
      flex-direction: column;
      height: 100vh;
      font-family: system-ui, sans-serif;
      background: var(--bg-input);
      color: var(--text-main);
    }

    @media (prefers-color-scheme: dark) {
      :host {
        --bg-panel: #4d4d4d;
        --bg-input: #1e1e1e;
        --bg-label: #000;
        --text-main: #e0e0e0;
        --text-label: #bbb;
        --border-color: #444;
        --border-preview: #333;
      }
    }

    .top-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 6px 12px;
      background: var(--bg-label);
      color: var(--text-label);
      border-bottom: 1px solid var(--border-color);
      font-size: 13px;
      flex-shrink: 0;
    }

    .top-bar-title {
      display: flex;
      align-items: center;
      gap: 8px;
      font-weight: bold;
    }

    .top-bar-icon {
      width: 16px;
      height: 16px;
      flex-shrink: 0;
    }

    .doc-link {
      color: #5ce1ff;
      text-decoration: none;
      font-size: 12px;
    }

    .doc-link:hover {
      text-decoration: underline;
    }

    .main-grid {
      flex: 1;
      min-height: 0;
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      grid-template-rows: minmax(0, 1fr);
      gap: 10px;
      padding: 10px;
      box-sizing: border-box;
    }

    .input-col {
      display: flex;
      flex-direction: column;
    }

    .split-col {
      display: grid;
      grid-template-columns: minmax(0, 1fr);
      grid-template-rows: repeat(2, minmax(0, 1fr));
      gap: 10px;
      min-width: 0;
      min-height: 0;
    }

    .panel {
      display: flex;
      flex-direction: column;
      border: 1px solid var(--border-color);
      border-radius: 4px;
      overflow: hidden;
      background: var(--bg-panel);
      min-width: 0;
      min-height: 0;
    }

    .label {
      background: var(--bg-label);
      color: var(--text-label);
      padding: 6px 12px;
      font-size: 12px;
      font-weight: bold;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-shrink: 0;
    }

    .status {
      font-weight: normal;
      opacity: 0.85;
    }

    .status-error {
      color: #ff8a80;
    }

    .toggle-btn {
      background: transparent;
      color: var(--text-label);
      border: 1px solid currentColor;
      border-radius: 3px;
      padding: 1px 6px;
      font-size: 11px;
      cursor: pointer;
      opacity: 0.85;
    }

    .toggle-btn:hover {
      opacity: 1;
    }

    .trace-list {
      flex: 1;
      min-width: 0;
      min-height: 0;
      overflow: auto;
      padding: 6px 8px;
      font-family: monospace;
      font-size: 11.5px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .trace-row {
      display: flex;
      align-items: flex-start;
      gap: 6px;
      line-height: 1.35;
      word-break: break-word;
    }

    .badge {
      flex-shrink: 0;
      padding: 1px 5px;
      border-radius: 3px;
      font-size: 10px;
      font-weight: bold;
      text-transform: uppercase;
      color: #fff;
      background: #666;
    }

    .badge-kept { background: #2e7d32; }
    .badge-modified { background: #1565c0; }
    .badge-dropped { background: #c62828; }
    .badge-removed { background: #ad1457; }
    .badge-unwrapped { background: #ef6c00; }
    .badge-stripped-children { background: #6a1b9a; }
    .badge-error { background: #b71c1c; }

    .trace-empty {
      opacity: 0.65;
      padding: 6px;
    }

    textarea, pre, .preview {
      flex: 1;
      min-width: 0;
      min-height: 0;
      margin: 0;
      padding: 10px;
      overflow: auto;
      border: none;
      color: inherit;
    }

    textarea {
      background: var(--bg-input);
      font-family: monospace;
      resize: none;
      outline: none;
    }

    pre {
      font-size: 12px;
      margin: 0;
      white-space: pre-wrap;
      word-break: break-all;
    }

    .preview {
      border-top: 1px solid var(--border-preview);
      background: var(--bg-panel);
      width: 100%;
      height: 100%;
    }
  `;

  static properties = {
    input: { type: String },
    domSanitized: { type: String },
    tokSanitized: { type: String },
    tookDOM: { type: Number },
    tookTOK: { type: Number },
    trace: { type: Array },
    showKept: { type: Boolean },
    status: { type: String },
    error: { type: String },
  };

  constructor() {
    super();
    this.input = `<h1>Test</h1>
<u>These tags <i> are not </u> balanced </i>
<br><br>
</div> This closing tag is orphaned...
<br><br>
<img src=x onerror=alert(1)></img>
<br><br>
<A href="https://usethis.com" href="malicious" onclick=alert(1)>duplicated attributes are invalid</a>`;
    this.domSanitized = '';
    this.tokSanitized = '';
    this.tookDOM = null;
    this.tookTOK = null;
    this.trace = [];
    this.showKept = false;
    this.status = PLAYGROUND_MODE === 'wasm' ? 'Loading WebAssembly…' : '';
    this.error = '';

    this._worker = null;
    this._workerReady = false;
    this._workerBusy = false;
    this._queuedInput = null;
    this._nextRequestId = 0;
    this._latestRequestId = 0;
  }

  connectedCallback() {
    super.connectedCallback();
    if (PLAYGROUND_MODE === 'wasm') {
      this._initWorker();
    }
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    if (this._worker) {
      this._worker.terminate();
      this._worker = null;
    }
  }

  _initWorker() {
    const worker = new Worker('./worker.js');
    this._worker = worker;

    worker.onmessage = (event) => {
      const msg = event.data;
      if (!msg) return;

      if (msg.type === 'ready') {
        this._workerReady = true;
        this.status = '';
        this.error = '';
        this._flushWorkerQueue();
        return;
      }

      if (msg.type === 'init-error') {
        this._workerReady = false;
        this._workerBusy = false;
        this.status = '';
        this.error = msg.error || 'Failed to initialize WebAssembly';
        return;
      }

      if (msg.type === 'result') {
        this._workerBusy = false;
        if (msg.id === this._latestRequestId) {
          this._applyResponse(msg.data);
        }
        this._flushWorkerQueue();
        return;
      }

      if (msg.type === 'error') {
        this._workerBusy = false;
        if (msg.id === this._latestRequestId) {
          this.error = msg.error || 'Sanitization failed';
        }
        this._flushWorkerQueue();
      }
    };

    worker.onerror = (event) => {
      this._workerReady = false;
      this._workerBusy = false;
      this.status = '';
      this.error = event.message || 'Web Worker error';
    };
  }

  _flushWorkerQueue() {
    if (!this._worker || !this._workerReady || this._workerBusy) {
      return;
    }
    if (this._queuedInput === null) {
      return;
    }
    const input = this._queuedInput;
    this._queuedInput = null;
    this._workerBusy = true;
    const id = ++this._nextRequestId;
    this._latestRequestId = id;
    this._worker.postMessage({ type: 'sanitize', id, input });
  }

  _applyResponse(data) {
    this.domSanitized = data.DOMSanitized ?? '';
    this.tokSanitized = data.TOKSanitized ?? '';
    this.tookDOM = data.TookDOMUs ?? null;
    this.tookTOK = data.TookTOKUs ?? null;
    this.trace = data.Trace || [];
    this.error = '';
  }

  async requestSanitization(htmlInput) {
    if (PLAYGROUND_MODE === 'wasm') {
      this._queuedInput = htmlInput;
      this._flushWorkerQueue();
      return;
    }

    const id = ++this._nextRequestId;
    this._latestRequestId = id;
    try {
      const response = await fetch('/api/sanitize.json', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(htmlInput),
      });

      if (!response.ok) {
        throw new Error(`Server responded with ${response.status}`);
      }

      const data = await response.json();
      if (id === this._latestRequestId) {
        this._applyResponse(data);
      }
    } catch (error) {
      console.error('Sanitization fetch failed:', error);
      if (id === this._latestRequestId) {
        this.error = error instanceof Error ? error.message : String(error);
      }
    }
  }

  toggleShowKept() {
    this.showKept = !this.showKept;
  }

  handleInput(e) {
    this.input = e.target.value;
    this.requestSanitization(this.input);
  }

  firstUpdated() {
    this.requestSanitization(this.input);
  }

  render() {
    const visibleTrace = this.showKept
      ? this.trace
      : this.trace.filter((e) => e.Action !== 'kept');
    return html`
      <header class="top-bar">
        <span class="top-bar-title">
          <img class="top-bar-icon" src="./favicon.svg" alt="" />
          Go HTML Sanitizer Playground
        </span>
        <a
          class="doc-link"
          href="https://pkg.go.dev/github.com/empijei/go-html-sanitizer"
          target="_blank"
          rel="noopener noreferrer"
        >
          pkg.go.dev documentation &#x2197;
        </a>
      </header>
      <div class="main-grid">
        <div class="split-col">
          <div class="panel">
            <div class="label">
              <span>Input HTML</span>
              ${this.error
                ? html`<span class="status status-error">${this.error}</span>`
                : this.status
                  ? html`<span class="status">${this.status}</span>`
                  : ''}
            </div>
            <textarea .value="${this.input}" @input="${this.handleInput}"></textarea>
          </div>
          <div class="panel">
            <div class="label">
              <span>DOM Debug Trace (${visibleTrace.length}/${this.trace.length})</span>
              <button class="toggle-btn" @click="${this.toggleShowKept}">
                ${this.showKept ? 'Hide kept' : 'Show kept'}
              </button>
            </div>
            <div class="trace-list">
              ${visibleTrace.length === 0
                ? html`<div class="trace-empty">No events</div>`
                : visibleTrace.map(
                    (e) => html`
                      <div class="trace-row">
                        <span class="badge badge-${e.Action}">${e.Action}</span>
                        <span>${e.Summary}</span>
                      </div>
                    `
                  )}
            </div>
          </div>
        </div>

        <div class="split-col">
          <div class="panel">
            <div class="label">
              <span>DOM-Based Sanitizer (Source)</span>
              ${this.tookDOM !== null
                ? html`<span title="Median duration over a short burst">[x&#x0303; ${this.tookDOM}μs]</span>`
                : ''}
            </div>
            <pre><code>${this.domSanitized}</code></pre>
          </div>
          <div class="panel">
            <div class="label">
              <span>Token-Based Sanitizer (Source)</span>
              ${this.tookTOK !== null
                ? html`<span title="Median duration over a short burst">[x&#x0303; ${this.tookTOK}μs]</span>`
                : ''}
            </div>
            <pre><code>${this.tokSanitized}</code></pre>
          </div>
        </div>

        <div class="split-col">
          <div class="panel">
            <div class="label">DOM-Based: Preview</div>
            <iframe class="preview" sandbox="" .srcdoc="${this.domSanitized}"></iframe>
          </div>
          <div class="panel">
            <div class="label">Token-Based: Preview</div>
            <iframe class="preview" sandbox="" .srcdoc="${this.tokSanitized}"></iframe>
          </div>
        </div>
      </div>
    `;
  }
}

customElements.define('multi-sanitizer', MultiSanitizer);
