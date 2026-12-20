// Offline O(1) Bloom filter matching harness/src/build-threat-bloom.py byte-for-byte
const textEncoder = new TextEncoder();

export function fnv1a32(text) {
    const bytes = textEncoder.encode(text);
    let h = 0x811c9dc5;
    for (const byte of bytes) {
        h ^= byte;
        h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h >>> 0;
}

export function djb2_32(text) {
    const bytes = textEncoder.encode(text);
    let h = 5381;
    for (const byte of bytes) {
        h = (Math.imul(h, 33) + byte) >>> 0;
    }
    return h >>> 0;
}

function decodeBase64(b64) {
    if (typeof Buffer !== "undefined") {
        return new Uint8Array(Buffer.from(b64, "base64"));
    }
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

function encodeBase64(bytes) {
    if (typeof Buffer !== "undefined") {
        return Buffer.from(bytes).toString("base64");
    }
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}

export function createBloomFilter(domains, numBits = 4096, numHashes = 7) {
    const safeBits = Math.ceil(numBits / 8) * 8;
    const bytes = new Uint8Array(safeBits / 8);
    let count = 0;
    for (const raw of domains || []) {
        const domain = (raw || "").trim().toLowerCase().replace(/\.$/, "");
        if (!domain || !domain.includes(".")) continue;
        count += 1;
        const h1 = fnv1a32(domain);
        const h2 = djb2_32(domain) || 1;
        for (let i = 0; i < numHashes; i++) {
            const bitIdx = ((h1 + Math.imul(i, h2)) >>> 0) % safeBits;
            bytes[bitIdx >> 3] |= (1 << (bitIdx & 7));
        }
    }
    return {
        version: 1,
        numBits: safeBits,
        numHashes,
        domainCount: count,
        bitsetBase64: encodeBase64(bytes),
    };
}

const decodedCache = new WeakMap();

export function bloomHas(bloomData, domain) {
    if (!bloomData || !bloomData.bitsetBase64 || !bloomData.numBits || !bloomData.numHashes) {
        return false;
    }
    const normalized = (domain || "").trim().toLowerCase().replace(/\.$/, "");
    if (!normalized || !normalized.includes(".")) return false;

    let bytes = decodedCache.get(bloomData);
    if (!bytes) {
        bytes = decodeBase64(bloomData.bitsetBase64);
        decodedCache.set(bloomData, bytes);
    }
    const numBits = bloomData.numBits;
    const numHashes = bloomData.numHashes;
    const h1 = fnv1a32(normalized);
    const h2 = djb2_32(normalized) || 1;

    for (let i = 0; i < numHashes; i++) {
        const bitIdx = ((h1 + Math.imul(i, h2)) >>> 0) % numBits;
        if ((bytes[bitIdx >> 3] & (1 << (bitIdx & 7))) === 0) {
            return false;
        }
    }
    return true;
}
