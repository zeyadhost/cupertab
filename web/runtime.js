/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

addToLibrary({
  touchhle_report_panic__deps: ['$UTF8ToString'],
  touchhle_report_panic: (message, len) => {
    globalThis.touchHLEPanicked?.(UTF8ToString(message, len));
  },
  $touchHLEChannel: null,
  touchhle_yield__async: 'auto',
  touchhle_yield__deps: ['$touchHLEChannel'],
  touchhle_yield: () => {
    if (Module['touchHLEFirmware'] && document.visibilityState === 'visible' &&
        typeof MessageChannel === 'function') {
      // Yield to browser input without incurring the nested timer delay.
      touchHLEChannel ??= new MessageChannel();
      return new Promise((resolve) => {
        touchHLEChannel.port1.onmessage = () => {
          touchHLEChannel.port1.onmessage = null;
          resolve();
        };
        touchHLEChannel.port2.postMessage(null);
      });
    }
    if (globalThis.scheduler?.yield &&
        document.visibilityState === 'visible' &&
        (Module['touchHLEFastStart'] || performance.now() < Module['touchHLEFastUntil'])) {
      return globalThis.scheduler.yield();
    }
    return new Promise((resolve) => setTimeout(resolve, 0));
  },
  touchhle_rootfs_blob_size: () => globalThis.touchHLERootfsBlob?.size || 0,
  touchhle_rootfs_blob_read: (offset, len, dest) => {
    const blob = globalThis.touchHLERootfsBlob;
    if (!blob || offset >= blob.size) return -1;
    len = Math.min(len, blob.size - offset);
    // Prefix one non-BOM byte so Chromium cannot strip or reinterpret a
    // byte-order mark at the start of the requested slice.
    const prefixed = new Blob([new Uint8Array(1), blob.slice(offset, offset + len)]);
    const url = URL.createObjectURL(prefixed);
    let text;
    try {
      const xhr = new XMLHttpRequest();
      xhr.open('GET', url, false);
      // Documents cannot synchronously receive ArrayBuffers. The legacy
      // binary charset preserves each byte in the low eight bits of one
      // UTF-16 code unit; writing to a Uint8Array truncates back to it.
      xhr.overrideMimeType('text/plain; charset=x-user-defined');
      xhr.send();
      if (xhr.status !== 200 && xhr.status !== 0) return -1;
      text = xhr.responseText;
    } catch (e) {
      return -1;
    } finally {
      URL.revokeObjectURL(url);
    }
    if (text.length !== len + 1) return -1;
    const out = HEAPU8.subarray(dest >>> 0, (dest >>> 0) + len);
    for (let i = 0; i < len; i++) out[i] = text.charCodeAt(i + 1);
    return len;
  },
  touchhle_end_fast_start: () => {
    Module['touchHLEFastStart'] = false;
  },
  touchhle_jit_enabled: () => Module['touchHLEJit'] !== false,
  touchhle_jit_compile__deps: ['$addFunction', '$wasmMemory'],
  touchhle_jit_compile: (ptr, size) => {
    try {
      const bytes = HEAPU8.subarray(ptr >>> 0, (ptr >>> 0) + size);
      const module = new WebAssembly.Module(bytes);
      const instance = new WebAssembly.Instance(module, {env: {memory: wasmMemory}});
      return addFunction(instance.exports.run);
    } catch (e) {
      console.warn('touchHLE: Wasm JIT unavailable; using the interpreter', e);
      return 0;
    }
  },
  touchhle_jit_release__deps: ['$removeFunction'],
  touchhle_jit_release: (slot) => removeFunction(slot),
});
