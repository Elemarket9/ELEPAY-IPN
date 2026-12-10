#!/usr/bin/env node
// Zero-dependency Node 22 ISO 8583 ASCII-bitmap + 2-byte big-endian framing helper.
// Can be imported as ESM or invoked as a CLI from bash E2E tests.
import { fileURLToPath } from "node:url";

// Field definitions matching standard ASCII ISO 8583 wire layout used by ELEPAY-IPN.
const FIELD_SPECS = {
  2: { type: "LLVAR" },
  3: { type: "FIXED", len: 6 },
  4: { type: "FIXED", len: 12 },
  7: { type: "FIXED", len: 10 },
  11: { type: "FIXED", len: 6 },
  12: { type: "FIXED", len: 6 },
  13: { type: "FIXED", len: 4 },
  15: { type: "FIXED", len: 4 },
  32: { type: "LLVAR" },
  33: { type: "LLVAR" },
  37: { type: "FIXED", len: 12 },
  38: { type: "FIXED", len: 6 },
  39: { type: "FIXED", len: 2 },
  41: { type: "FIXED", len: 8 },
  48: { type: "LLLVAR" },
  49: { type: "FIXED", len: 3 },
  90: { type: "FIXED", len: 42 },
  102: { type: "LLVAR" },
  103: { type: "LLVAR" },
};

export function encodeIso8583(mti, fields) {
  if (!/^[0-9]{4}$/.test(mti)) {
    throw new Error(`Invalid MTI: ${mti}`);
  }
  const nums = [];
  for (const k of Object.keys(fields)) {
    if (!/^[0-9]+$/.test(k)) {
      throw new Error(`Invalid ISO 8583 DE key: ${k}`);
    }
    const n = Number(k);
    if (!Number.isInteger(n) || n < 2 || n > 128) {
      throw new Error(`Out-of-range ISO 8583 DE key: ${k}`);
    }
    nums.push(n);
  }
  nums.sort((a, b) => a - b);

  const hasSecondary = nums.some((n) => n > 64);
  const bitmapBits = new Uint8Array(hasSecondary ? 16 : 8);
  const setBit = (bit) => {
    const idx = Math.floor((bit - 1) / 8);
    const offset = 7 - ((bit - 1) % 8);
    bitmapBits[idx] |= 1 << offset;
  };
  if (hasSecondary) setBit(1);
  for (const n of nums) setBit(n);

  const bitmapHex = Buffer.from(bitmapBits).toString("hex").toUpperCase();
  let body = "";
  for (const n of nums) {
    const spec = FIELD_SPECS[n];
    if (!spec) throw new Error(`Unsupported ISO 8583 DE ${n}`);
    const val = String(fields[n]);
    if (spec.type === "FIXED") {
      if (val.length !== spec.len) {
        throw new Error(`DE ${n} expected length ${spec.len}, got ${val.length} (${val})`);
      }
      body += val;
    } else if (spec.type === "LLVAR") {
      if (val.length > 99) throw new Error(`DE ${n} LLVAR overflow: ${val.length}`);
      body += String(val.length).padStart(2, "0") + val;
    } else if (spec.type === "LLLVAR") {
      if (val.length > 999) throw new Error(`DE ${n} LLLVAR overflow: ${val.length}`);
      body += String(val.length).padStart(3, "0") + val;
    }
  }
  return mti + bitmapHex + body;
}

export function decodeIso8583(raw) {
  const s = String(raw).replace(/[\r\n]+$/, "");
  if (s.length < 20) throw new Error("ISO 8583 message too short");
  const mti = s.slice(0, 4);
  if (!/^[0-9]{4}$/.test(mti)) throw new Error(`Invalid MTI: ${mti}`);
  const primaryHex = s.slice(4, 20);
  if (!/^[0-9A-Fa-f]{16}$/.test(primaryHex)) throw new Error(`Invalid primary bitmap hex: ${primaryHex}`);
  const primaryBytes = Buffer.from(primaryHex, "hex");
  const hasSecondary = (primaryBytes[0] & 0x80) !== 0;
  let pos = 20;
  let bitmapBytes = primaryBytes;
  if (hasSecondary) {
    if (s.length < 36) throw new Error("ISO 8583 message truncated before secondary bitmap");
    const secondaryHex = s.slice(20, 36);
    if (!/^[0-9A-Fa-f]{16}$/.test(secondaryHex)) throw new Error(`Invalid secondary bitmap hex: ${secondaryHex}`);
    bitmapBytes = Buffer.concat([primaryBytes, Buffer.from(secondaryHex, "hex")]);
    pos = 36;
  }
  const fields = {};
  const maxBit = hasSecondary ? 128 : 64;
  for (let bit = 2; bit <= maxBit; bit++) {
    const idx = Math.floor((bit - 1) / 8);
    const offset = 7 - ((bit - 1) % 8);
    if ((bitmapBytes[idx] & (1 << offset)) === 0) continue;
    const spec = FIELD_SPECS[bit];
    if (!spec) throw new Error(`Unsupported DE ${bit} at pos ${pos}`);
    if (spec.type === "FIXED") {
      if (pos + spec.len > s.length) throw new Error(`DE ${bit} truncated at pos ${pos}`);
      fields[bit] = s.slice(pos, pos + spec.len);
      pos += spec.len;
    } else if (spec.type === "LLVAR") {
      if (pos + 2 > s.length) throw new Error(`DE ${bit} LLVAR length prefix truncated at pos ${pos}`);
      const lenStr = s.slice(pos, pos + 2);
      if (!/^[0-9]{2}$/.test(lenStr)) throw new Error(`DE ${bit} invalid LLVAR length: ${lenStr}`);
      const len = Number(lenStr);
      pos += 2;
      if (pos + len > s.length) throw new Error(`DE ${bit} LLVAR payload truncated at pos ${pos}`);
      fields[bit] = s.slice(pos, pos + len);
      pos += len;
    } else if (spec.type === "LLLVAR") {
      if (pos + 3 > s.length) throw new Error(`DE ${bit} LLLVAR length prefix truncated at pos ${pos}`);
      const lenStr = s.slice(pos, pos + 3);
      if (!/^[0-9]{3}$/.test(lenStr)) throw new Error(`DE ${bit} invalid LLLVAR length: ${lenStr}`);
      const len = Number(lenStr);
      pos += 3;
      if (pos + len > s.length) throw new Error(`DE ${bit} LLLVAR payload truncated at pos ${pos}`);
      fields[bit] = s.slice(pos, pos + len);
      pos += len;
    }
  }
  if (pos !== s.length) {
    throw new Error(`Trailing bytes in ISO 8583 message: parsed ${pos} of ${s.length}`);
  }
  return { mti, fields };
}

export function encodeFrame(payload) {
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), "ascii");
  if (buf.length > 65535) {
    throw new RangeError(`Frame payload length ${buf.length} exceeds 2-byte big-endian max 65535`);
  }
  const header = Buffer.alloc(2);
  header.writeUInt16BE(buf.length, 0);
  return Buffer.concat([header, buf]);
}

export function decodeFrame(framed) {
  if (!Buffer.isBuffer(framed)) throw new TypeError("decodeFrame requires a Buffer");
  if (framed.length < 2) throw new Error("Frame shorter than 2-byte header");
  const len = framed.readUInt16BE(0);
  if (framed.length < 2 + len) throw new Error(`Truncated frame: expected ${len}, got ${framed.length - 2}`);
  return framed.subarray(2, 2 + len);
}

// CLI mode:
//   node iso8583-wire.mjs build <MTI> <k=v> [k=v ...]
//   node iso8583-wire.mjs parse <RAW_ASCII>
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "build") {
    const [mti, ...pairs] = rest;
    const fields = {};
    for (const pair of pairs) {
      const eq = pair.indexOf("=");
      if (eq < 1) throw new Error(`Bad field spec: ${pair}`);
      const k = Number(pair.slice(0, eq));
      const v = pair.slice(eq + 1);
      fields[k] = v;
    }
    process.stdout.write(encodeIso8583(mti, fields) + "\n");
  } else if (cmd === "parse") {
    const parsed = decodeIso8583(rest.join(" "));
    process.stdout.write(JSON.stringify(parsed) + "\n");
  } else {
    console.error("Usage: iso8583-wire.mjs build <MTI> <DE=VAL>... | parse <RAW>");
    process.exit(2);
  }
}
