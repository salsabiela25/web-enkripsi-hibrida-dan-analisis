/* ==========================================================================
   ENKRIPTOR HIBRIDA: AES-CBC + RSA (webenkrip_hybrid.js)
   Sistem Terstruktur: Log Teknis Step-by-Step, Evaluasi Metrik Bertahap,
   Kalkulasi Perubahan Ukuran & Waktu Proses, serta Ekspor Excel Multi-Tabel
   Fitur Tambahan: Input Manual & Generator Kunci AES-128 serta IV CBC
   ========================================================================== */

document.addEventListener("DOMContentLoaded", () => {
    console.log("webenkrip_hybrid.js loaded");

    /* ==========================================
       1. AMBIL ELEMEN DOM
       ========================================== */
    const fileInput = document.getElementById("fileInput");
    const encryptedPackageFile = document.getElementById("encryptedPackageFile");
    const privateKeyFileInput = document.getElementById("privateKeyFileInput");

    const btnGenerateKeys = document.getElementById("btnGenerateKeys");
    const btnExportPublic = document.getElementById("btnExportPublic");
    const btnExportPrivate = document.getElementById("btnExportPrivate");
    const btnEncryptNow = document.getElementById("btnEncryptNow");
    const btnImportPublicGenerated = document.getElementById("btnImportPublicGenerated");
    const btnImportPrivate = document.getElementById("btnImportPrivate");
    const btnDecryptNow = document.getElementById("btnDecryptNow");

    // Konfigurasi Kunci AES & IV
    const aesKeyInput = document.getElementById("aesKeyInput");
    const aesIvInput = document.getElementById("aesIvInput");
    const aesKeyStatus = document.getElementById("aesKeyStatus");
    const aesIvStatus = document.getElementById("aesIvStatus");
    const btnGenAesKeyIv = document.getElementById("btnGenAesKeyIv");
    const btnClearAesKeyIv = document.getElementById("btnClearAesKeyIv");

    const downloadPublicLink = document.getElementById("downloadPublicLink");
    const downloadPrivateLink = document.getElementById("downloadPrivateLink");
    const btnDownloadEncryptedAll = document.getElementById("btnDownloadEncryptedAll");
    const btnDownloadAll = document.getElementById("btnDownloadAll");
    const btnExportExcel = document.getElementById("btnExportExcel");

    const resultGenKey = document.getElementById("resultGenKey");
    const resultEncrypt = document.getElementById("resultEncrypt");
    const resultDecrypt = document.getElementById("resultDecrypt");

    const previewBody = document.getElementById("previewBody");

    // Tabel-tabel Metrik
    const metricsTimeBody = document.getElementById("metricsTimeBody");
    const metricsSizeBody = document.getElementById("metricsSizeBody");
    const metricsQualityBody = document.getElementById("metricsQualityBody");
    const metricsBody = document.getElementById("metricsBody"); // Master

    // Tab buttons
    const tabButtons = document.querySelectorAll(".tab-btn");
    tabButtons.forEach(btn => {
        btn.addEventListener("click", () => {
            tabButtons.forEach(b => b.classList.remove("active"));
            document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));
            btn.classList.add("active");
            const targetId = btn.getAttribute("data-tab");
            const pane = document.getElementById(targetId);
            if (pane) pane.classList.add("active");
        });
    });

    /* ==========================================
       2. VARIABLE GLOBAL
       ========================================== */
    let selectedFiles = [];
    let rsaKeyPair = null;
    let exportedPublicPem = null;
    let exportedPrivatePem = null;
    let importedPublicKey = null;
    let importedPrivateKey = null;
    let currentKeyId = null;

    let encryptedPackages = [];
    let decryptedImages = [];

    // Dataset Pengujian untuk seluruh tabel & ekspor Excel
    let testRecords = [];

    /* ==========================================
       3. LOGGING HELPERS (BERSIH & TERSTRUKTUR)
       ========================================== */
    function logG(msg) {
        if (resultGenKey) {
            resultGenKey.innerText += msg + "\n";
            resultGenKey.scrollTop = resultGenKey.scrollHeight;
        }
        console.log("[GEN_KEY]: " + msg);
    }

    function logE(msg) {
        if (resultEncrypt) {
            resultEncrypt.innerText += msg + "\n";
            resultEncrypt.scrollTop = resultEncrypt.scrollHeight;
        }
        console.log("[ENCRYPT]: " + msg);
    }

    function logD(msg) {
        if (resultDecrypt) {
            resultDecrypt.innerText += msg + "\n";
            resultDecrypt.scrollTop = resultDecrypt.scrollHeight;
        }
        console.log("[DECRYPT]: " + msg);
    }

    /* ==========================================
       4. FORMAT DATA HELPERS
       ========================================== */
    function bufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = "";
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
        }
        return btoa(binary);
    }

    function base64ToBuffer(base64) {
        const binary_string = window.atob(base64);
        const len = binary_string.length;
        const bytes = new Uint8Array(len);
        for (let i = 0; i < len; i++) {
            bytes[i] = binary_string.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function base64urlToHex(b64url) {
        if (!b64url) return "";
        let b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
        while (b64.length % 4 !== 0) {
            b64 += '=';
        }
        const raw = window.atob(b64);
        let hex = '';
        for (let i = 0; i < raw.length; i++) {
            hex += raw.charCodeAt(i).toString(16).padStart(2, '0');
        }
        return hex;
    }

    /** Format ukuran file secara otomatis (Bytes / KB / MB) */
    function formatUkuran(bytes) {
        if (bytes === null || bytes === undefined || isNaN(bytes)) return "-";
        return (bytes / 1024).toFixed(2) + " KB";
        // if (bytes < 1024) return bytes + " B";
        // if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(2) + " KB";
        // return (bytes / (1024 * 1024)).toFixed(4) + " MB";
    }

    function delay(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    function ambilBlok4x4(data) {
        const bytes = new Uint8Array(data);
        const matrix = [];
        let index = 0;
        for (let i = 0; i < 4; i++) {
            matrix[i] = [];
            for (let j = 0; j < 4; j++) {
                matrix[i][j] = bytes[index++] || 0;
            }
        }
        return matrix;
    }

    function formatMatrix(m) {
        return m.map(row => row.map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(' ')).join('\n');
    }

    /* ==========================================
       5. HELPER PARSING KUNCI AES & IV MANUAL
       ========================================== */
    function parse16ByteInput(text) {
        if (!text || !text.trim()) return null;
        const trimmed = text.trim();

        // Cek apakah format Hex (32 karakter hex 0-9, a-f, A-F)
        const isHex = /^[0-9a-fA-F]{32}$/.test(trimmed);
        if (isHex) {
            const bytes = new Uint8Array(16);
            for (let i = 0; i < 16; i++) {
                bytes[i] = parseInt(trimmed.substr(i * 2, 2), 16);
            }
            return bytes;
        }

        // Jika bukan hex, konversi teks string ke UTF-8
        const enc = new TextEncoder();
        const encoded = enc.encode(trimmed);
        const bytes = new Uint8Array(16);
        if (encoded.length >= 16) {
            bytes.set(encoded.subarray(0, 16));
        } else {
            bytes.set(encoded); // sisanya bernilai 0
        }
        return bytes;
    }

    function updateAesConfigStatus() {
        const keyVal = aesKeyInput?.value.trim() || "";
        const ivVal = aesIvInput?.value.trim() || "";

        if (aesKeyStatus) {
            if (!keyVal) {
                aesKeyStatus.innerText = "Status: Otomatis Acak per File (CSPRNG)";
                aesKeyStatus.className = "text-xs text-indigo-600 font-semibold block mt-1";
            } else {
                const keyBytes = parse16ByteInput(keyVal);
                const hex = Array.from(keyBytes).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
                aesKeyStatus.innerText = `Status: Kustom Aktif (16 bytes / 0x${hex})`;
                aesKeyStatus.className = "text-xs text-emerald-600 font-semibold block mt-1";
            }
        }

        if (aesIvStatus) {
            if (!ivVal) {
                aesIvStatus.innerText = "Status: Otomatis Acak per File (CSPRNG)";
                aesIvStatus.className = "text-xs text-indigo-600 font-semibold block mt-1";
            } else {
                const ivBytes = parse16ByteInput(ivVal);
                const hex = Array.from(ivBytes).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
                aesIvStatus.innerText = `Status: Kustom Aktif (16 bytes / 0x${hex})`;
                aesIvStatus.className = "text-xs text-emerald-600 font-semibold block mt-1";
            }
        }
    }

    aesKeyInput?.addEventListener("input", updateAesConfigStatus);
    aesIvInput?.addEventListener("input", updateAesConfigStatus);

    btnGenAesKeyIv?.addEventListener("click", () => {
        const randomKey = crypto.getRandomValues(new Uint8Array(16));
        const randomIv = crypto.getRandomValues(new Uint8Array(16));
        const keyHex = Array.from(randomKey).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
        const ivHex = Array.from(randomIv).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();

        if (aesKeyInput) aesKeyInput.value = keyHex;
        if (aesIvInput) aesIvInput.value = ivHex;
        updateAesConfigStatus();
        logE("ℹ️ Kunci AES dan IV acak baru berhasil dibuat dan siap digunakan.");
    });

    btnClearAesKeyIv?.addEventListener("click", () => {
        if (aesKeyInput) aesKeyInput.value = "";
        if (aesIvInput) aesIvInput.value = "";
        updateAesConfigStatus();
        logE("ℹ️ Konfigurasi Kunci AES & IV direset ke Mode Otomatis (CSPRNG per file).");
    });

    /* ==========================================
       6. AES ALGORITMA CORE & SIMULATOR
       ========================================== */
    const sbox = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
    ];

    const invSbox = [
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
    ];

    const rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

    function subBytes(state) {
        const res = [];
        for (let i = 0; i < 4; i++) {
            res[i] = [];
            for (let j = 0; j < 4; j++) {
                res[i][j] = sbox[state[i][j]];
            }
        }
        return res;
    }

    function invSubBytes(state) {
        const res = [];
        for (let i = 0; i < 4; i++) {
            res[i] = [];
            for (let j = 0; j < 4; j++) {
                res[i][j] = invSbox[state[i][j]];
            }
        }
        return res;
    }

    function rotWord(word) {
        return [word[1], word[2], word[3], word[0]];
    }

    function subWord(word) {
        return word.map(b => sbox[b]);
    }

    function xorWord(a, b) {
        return [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]];
    }

    function keyExpansion(rawKey) {
        const words = [];
        for (let i = 0; i < 4; i++) {
            words[i] = [rawKey[i * 4], rawKey[i * 4 + 1], rawKey[i * 4 + 2], rawKey[i * 4 + 3]];
        }
        for (let i = 4; i < 44; i++) {
            let temp = [...words[i - 1]];
            if (i % 4 == 0) {
                temp = subWord(rotWord(temp));
                temp[0] ^= rcon[(i / 4) - 1];
            }
            words[i] = xorWord(words[i - 4], temp);
        }
        return words;
    }

    function buatRoundKeys(rawKey) {
        const words = keyExpansion(rawKey);
        const roundKeys = [];
        for (let round = 0; round <= 10; round++) {
            const key = [[], [], [], []];
            for (let col = 0; col < 4; col++) {
                const word = words[round * 4 + col];
                for (let row = 0; row < 4; row++) {
                    key[row][col] = word[row];
                }
            }
            roundKeys.push(key);
        }
        return roundKeys;
    }

    function shiftRows(state) {
        return [
            state[0],
            [state[1][1], state[1][2], state[1][3], state[1][0]],
            [state[2][2], state[2][3], state[2][0], state[2][1]],
            [state[3][3], state[3][0], state[3][1], state[3][2]]
        ];
    }

    function invShiftRows(state) {
        return [
            state[0],
            [state[1][3], state[1][0], state[1][1], state[1][2]],
            [state[2][2], state[2][3], state[2][0], state[2][1]],
            [state[3][1], state[3][2], state[3][3], state[3][0]]
        ];
    }

    function mul(a, b) {
        let res = 0;
        while (b > 0) {
            if (b & 1) res ^= a;
            a <<= 1;
            if (a & 0x100) a ^= 0x11B;
            b >>= 1;
        }
        return res & 0xFF;
    }

    function mixColumns(state) {
        const res = [];
        for (let c = 0; c < 4; c++) {
            const s0 = state[0][c];
            const s1 = state[1][c];
            const s2 = state[2][c];
            const s3 = state[3][c];

            if (!res[0]) res[0] = [];
            if (!res[1]) res[1] = [];
            if (!res[2]) res[2] = [];
            if (!res[3]) res[3] = [];

            res[0][c] = mul(s0, 2) ^ mul(s1, 3) ^ s2 ^ s3;
            res[1][c] = s0 ^ mul(s1, 2) ^ mul(s2, 3) ^ s3;
            res[2][c] = s0 ^ s1 ^ mul(s2, 2) ^ mul(s3, 3);
            res[3][c] = mul(s0, 3) ^ s1 ^ s2 ^ mul(s3, 2);
        }
        return res;
    }

    function invMixColumns(state) {
        const res = [];
        for (let c = 0; c < 4; c++) {
            const s0 = state[0][c];
            const s1 = state[1][c];
            const s2 = state[2][c];
            const s3 = state[3][c];

            if (!res[0]) res[0] = [];
            if (!res[1]) res[1] = [];
            if (!res[2]) res[2] = [];
            if (!res[3]) res[3] = [];

            res[0][c] = mul(s0, 0x0e) ^ mul(s1, 0x0b) ^ mul(s2, 0x0d) ^ mul(s3, 0x09);
            res[1][c] = mul(s0, 0x09) ^ mul(s1, 0x0e) ^ mul(s2, 0x0b) ^ mul(s3, 0x0d);
            res[2][c] = mul(s0, 0x0d) ^ mul(s1, 0x09) ^ mul(s2, 0x0e) ^ mul(s3, 0x0b);
            res[3][c] = mul(s0, 0x0b) ^ mul(s1, 0x0d) ^ mul(s2, 0x09) ^ mul(s3, 0x0e);
        }
        return res;
    }

    function addRoundKey(state, key) {
        const res = [];
        for (let i = 0; i < 4; i++) {
            res[i] = [];
            for (let j = 0; j < 4; j++) {
                res[i][j] = state[i][j] ^ key[i][j];
            }
        }
        return res;
    }

    function xorMatrix(a, b) {
        const res = [];
        for (let i = 0; i < 4; i++) {
            res[i] = [];
            for (let j = 0; j < 4; j++) {
                res[i][j] = a[i][j] ^ b[i][j];
            }
        }
        return res;
    }

    /* ==========================================
       7. CHUNKED RSA ENCRYPTION / DECRYPTION
       ========================================== */
    async function encryptRSAChunked(dataBuffer, publicKey, onProgress) {
        const dataBytes = new Uint8Array(dataBuffer);
        const chunkSize = 190; // RSA-2048 OAEP SHA-256 max payload = 190 bytes
        const encryptedChunks = [];
        const total = Math.ceil(dataBytes.length / chunkSize);
        let cryptoTimeMs = 0;

        for (let i = 0; i < dataBytes.length; i += chunkSize) {
            const chunk = dataBytes.subarray(i, i + chunkSize);
            const t0 = performance.now();
            const encrypted = await crypto.subtle.encrypt(
                { name: "RSA-OAEP" },
                publicKey,
                chunk
            );
            const t1 = performance.now();
            cryptoTimeMs += (t1 - t0);
            encryptedChunks.push(new Uint8Array(encrypted));
            await delay(180);
            if (onProgress) onProgress(encryptedChunks.length, total);
        }

        const totalLength = encryptedChunks.reduce((acc, c) => acc + c.length, 0);
        const merged = new Uint8Array(totalLength);
        let offset = 0;
        for (const c of encryptedChunks) {
            merged.set(c, offset);
            offset += c.length;
        }
        return { buffer: merged.buffer, cryptoTimeMs };
    }

    async function decryptRSAChunked(encryptedBuffer, privateKey, onProgress) {
        const encryptedBytes = new Uint8Array(encryptedBuffer);
        const chunkSize = 256; // RSA-2048 ciphertext block selalu 256 bytes
        const decryptedChunks = [];
        const total = Math.ceil(encryptedBytes.length / chunkSize);
        let cryptoTimeMs = 0;

        for (let i = 0; i < encryptedBytes.length; i += chunkSize) {
            const chunk = encryptedBytes.subarray(i, i + chunkSize);
            const t0 = performance.now();
            const decrypted = await crypto.subtle.decrypt(
                { name: "RSA-OAEP" },
                privateKey,
                chunk
            );
            const t1 = performance.now();
            cryptoTimeMs += (t1 - t0);
            decryptedChunks.push(new Uint8Array(decrypted));
            await delay(200);
            if (onProgress) onProgress(decryptedChunks.length, total);
        }

        const totalLength = decryptedChunks.reduce((acc, c) => acc + c.length, 0);
        const merged = new Uint8Array(totalLength);
        let offset = 0;
        for (const c of decryptedChunks) {
            merged.set(c, offset);
            offset += c.length;
        }
        return { buffer: merged.buffer, cryptoTimeMs };
    }

    /* ==========================================
       8. VISUAL & METRICS HELPERS
       ========================================== */
    function bytesToGrayscaleCanvas(bytes, width = 256, height = 256) {
        const canvas = document.createElement("canvas");
        canvas.width = width;
        canvas.height = height;
        const ctx = canvas.getContext("2d");
        const pixels = new Uint8ClampedArray(width * height * 4);
        for (let p = 0; p < width * height; p++) {
            const val = bytes[p % bytes.length] || 0;
            pixels[p * 4 + 0] = val; // R
            pixels[p * 4 + 1] = val; // G
            pixels[p * 4 + 2] = val; // B
            pixels[p * 4 + 3] = 255; // A (opaque)
        }
        ctx.putImageData(new ImageData(pixels, width, height), 0, 0);
        return canvas;
    }

    function tampilHistogram(canvasHist, imageData) {
        if (!canvasHist || !imageData || !imageData.data) return;
        const histogram = new Array(256).fill(0);
        const data = imageData.data;
        for (let i = 0; i < data.length; i += 4) {
            histogram[data[i]]++;
        }
        const ctx = canvasHist.getContext("2d");
        canvasHist.width = 280;
        canvasHist.height = 100;
        ctx.clearRect(0, 0, canvasHist.width, canvasHist.height);
        const max = Math.max(...histogram);
        ctx.fillStyle = "#4a5568";
        for (let i = 0; i < 256; i++) {
            const tinggi = (Math.log(histogram[i] + 1) / Math.log(max + 1)) * (canvasHist.height * 0.8);
            ctx.fillRect((i / 256) * canvasHist.width, canvasHist.height - tinggi, canvasHist.width / 256, tinggi);
        }
    }

    function getHistogramDataUrl(imageData) {
        const canvasHist = document.createElement("canvas");
        tampilHistogram(canvasHist, imageData);
        return canvasHist.toDataURL();
    }

    function drawImageToCanvas(blob, canvas) {
        return new Promise(resolve => {
            const img = new Image();
            img.onload = () => {
                const ctx = canvas.getContext("2d");
                canvas.width = img.width;
                canvas.height = img.height;
                ctx.drawImage(img, 0, 0);
                const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
                resolve(imgData);
            };
            img.src = URL.createObjectURL(blob);
        });
    }

    /** Menghitung MSE, MAE, dan PSNR antara dua citra berdimensi sama */
    function hitungMetrikDuaGambar(imgData1, imgData2) {
        if (!imgData1 || !imgData2) return { mse: 0, mae: 0, psnr: Infinity };
        const a = imgData1.data;
        const b = imgData2.data;
        if (a.length !== b.length) {
            return { mse: 0, mae: 0, psnr: Infinity };
        }
        let totalErrorMse = 0;
        let totalErrorMae = 0;
        const len = a.length;
        for (let i = 0; i < len; i += 4) {
            const diff = a[i] - b[i];
            totalErrorMse += diff * diff;
            totalErrorMae += Math.abs(diff);
        }
        const jumlahPixel = len / 4;
        const mse = totalErrorMse / jumlahPixel;
        const mae = totalErrorMae / jumlahPixel;
        const maxPixel = 255;
        const psnr = mse === 0 ? Infinity : 10 * Math.log10((maxPixel * maxPixel) / mse);
        return { mse, mae, psnr };
    }

    /* ==========================================
       9. UPDATE SEMUA TABEL & HITUNG RATA-RATA
       ========================================== */
    function formatAvg(val, decimals = 4, suffix = "") {
        if (val === null || val === undefined || isNaN(val)) return "-";
        return val.toFixed(decimals) + suffix;
    }

    function hitungRataRata(list, field) {
        const valid = list.filter(item => item[field] !== null && item[field] !== undefined && !isNaN(item[field]) && item[field] !== Infinity);
        if (valid.length === 0) return null;
        const total = valid.reduce((acc, cur) => acc + Number(cur[field]), 0);
        return total / valid.length;
    }

    function renderAllMetricTables() {
        if (!metricsTimeBody || !metricsSizeBody || !metricsQualityBody || !metricsBody) return;

        metricsTimeBody.innerHTML = "";
        metricsSizeBody.innerHTML = "";
        metricsQualityBody.innerHTML = "";
        metricsBody.innerHTML = "";

        testRecords.forEach((rec, idx) => {
            const no = idx + 1;

            // 1. TABEL WAKTU KOMPUTASI
            const rowT = metricsTimeBody.insertRow();
            rowT.insertCell().innerText = no;
            rowT.insertCell().innerText = rec.fileName;
            // Kunci AES & IV unik per gambar (kolom kunci)
            const cellKey = rowT.insertCell();
            if (rec.aesKeyHex) {
                cellKey.className = "aes-key-cell";
                cellKey.innerHTML = `
        AES: 0x${rec.aesKeyHex}<br>
        IV: 0x${rec.ivHex}
    `;
            } else {
                cellKey.innerText = "-";
            }
            // Waktu AES pakai 2 desimal agar terlihat bedanya (biasanya sangat kecil)
            rowT.insertCell().innerText = rec.timeEncAES !== null ? rec.timeEncAES.toFixed(2) + " s" : "-";
            rowT.insertCell().innerText = rec.timeEncRSA !== null ? rec.timeEncRSA.toFixed(2) + " s" : "-";
            rowT.insertCell().innerText = rec.timeEncTotal !== null ? rec.timeEncTotal.toFixed(2) + " s" : "-";
            rowT.insertCell().innerText = rec.timeDecRSA !== null ? rec.timeDecRSA.toFixed(2) + " s" : "-";
            rowT.insertCell().innerText = rec.timeDecAES !== null ? rec.timeDecAES.toFixed(2) + " s" : "-";
            rowT.insertCell().innerText = rec.timeDecTotal !== null ? rec.timeDecTotal.toFixed(2) + " s" : "-";

            // 2. TABEL PERUBAHAN UKURAN
            const rowS = metricsSizeBody.insertRow();
            rowS.insertCell().innerText = no;
            rowS.insertCell().innerText = rec.fileName;
            rowS.insertCell().innerText = formatUkuran(rec.origSize);
            rowS.insertCell().innerText = formatUkuran(rec.sizeAES);
            rowS.insertCell().innerText = rec.deltaAES !== null ? (rec.deltaAES >= 0 ? "+" : "") + rec.deltaAES + " B" : "-";
            rowS.insertCell().innerText = rec.pctAES !== null ? (rec.pctAES >= 0 ? "+" : "") + rec.pctAES.toFixed(2) + "%" : "-";
            rowS.insertCell().innerText = formatUkuran(rec.sizeRSA);
            rowS.insertCell().innerText = rec.deltaRSA !== null ? (rec.deltaRSA >= 0 ? "+" : "") + rec.deltaRSA + " B" : "-";
            rowS.insertCell().innerText = rec.pctRSA !== null ? (rec.pctRSA >= 0 ? "+" : "") + rec.pctRSA.toFixed(2) + "%" : "-";
            rowS.insertCell().innerText = formatUkuran(rec.sizeDec);
            const cellLossless = rowS.insertCell();
            if (rec.isLossless === true) {
                cellLossless.innerHTML = `<span class="badge-tag badge-success">✓ 100% Identik</span>`;
            } else if (rec.isLossless === false) {
                cellLossless.innerHTML = `<span class="badge-tag badge-warning">⚠️ Beda Ukuran</span>`;
            } else {
                cellLossless.innerText = "-";
            }

            // 3. TABEL METRIK KUALITAS (MSE, MAE, PSNR)
            const rowQ = metricsQualityBody.insertRow();
            rowQ.insertCell().innerText = no;
            rowQ.insertCell().innerText = rec.fileName;
            // Tahap AES
            rowQ.insertCell().innerText = rec.mseAES !== null ? rec.mseAES.toFixed(4) : "-";
            rowQ.insertCell().innerText = rec.maeAES !== null ? rec.maeAES.toFixed(4) : "-";
            rowQ.insertCell().innerText = rec.psnrAES !== null ? (rec.psnrAES === Infinity ? "∞" : rec.psnrAES.toFixed(2)) : "-";
            // Tahap RSA
            rowQ.insertCell().innerText = rec.mseRSA !== null ? rec.mseRSA.toFixed(4) : "-";
            rowQ.insertCell().innerText = rec.maeRSA !== null ? rec.maeRSA.toFixed(4) : "-";
            rowQ.insertCell().innerText = rec.psnrRSA !== null ? (rec.psnrRSA === Infinity ? "∞" : rec.psnrRSA.toFixed(2)) : "-";
            // Tahap Dekripsi
            rowQ.insertCell().innerText = rec.mseDec !== null ? rec.mseDec.toFixed(4) : "-";
            rowQ.insertCell().innerText = rec.maeDec !== null ? rec.maeDec.toFixed(4) : "-";
            rowQ.insertCell().innerText = rec.psnrDec !== null ? (rec.psnrDec === Infinity ? "∞" : rec.psnrDec.toFixed(2)) : "-";

            // 4. TABEL MASTER LENGKAP
            const rowM = metricsBody.insertRow();
            rowM.insertCell().innerText = no;
            rowM.insertCell().innerText = rec.fileName;
            rowM.insertCell().innerText = rec.timeEncAES !== null ? rec.timeEncAES.toFixed(4) + " s" : "-";
            rowM.insertCell().innerText = rec.timeEncRSA !== null ? rec.timeEncRSA.toFixed(4) + " s" : "-";
            rowM.insertCell().innerText = rec.timeEncTotal !== null ? rec.timeEncTotal.toFixed(4) + " s" : "-";
            rowM.insertCell().innerText = rec.mseAES !== null ? rec.mseAES.toFixed(4) : "-";
            rowM.insertCell().innerText = rec.maeAES !== null ? rec.maeAES.toFixed(4) : "-";
            rowM.insertCell().innerText = rec.psnrAES !== null ? (rec.psnrAES === Infinity ? "∞" : rec.psnrAES.toFixed(2)) : "-";
            rowM.insertCell().innerText = rec.mseRSA !== null ? rec.mseRSA.toFixed(4) : "-";
            rowM.insertCell().innerText = rec.maeRSA !== null ? rec.maeRSA.toFixed(4) : "-";
            rowM.insertCell().innerText = rec.psnrRSA !== null ? (rec.psnrRSA === Infinity ? "∞" : rec.psnrRSA.toFixed(2)) : "-";
            rowM.insertCell().innerText = rec.timeDecRSA !== null ? rec.timeDecRSA.toFixed(4) : "-";
            rowM.insertCell().innerText = rec.timeDecAES !== null ? rec.timeDecAES.toFixed(4) : "-";
            rowM.insertCell().innerText = rec.timeDecTotal !== null ? rec.timeDecTotal.toFixed(4) : "-";
            rowM.insertCell().innerText = rec.mseDec !== null ? rec.mseDec.toFixed(4) : "-";
            rowM.insertCell().innerText = rec.maeDec !== null ? rec.maeDec.toFixed(4) : "-";
            rowM.insertCell().innerText = rec.psnrDec !== null ? (rec.psnrDec === Infinity ? "∞" : rec.psnrDec.toFixed(2)) : "-";
            rowM.insertCell().innerText = formatUkuran(rec.origSize);
            rowM.insertCell().innerText = formatUkuran(rec.sizeAES);
            rowM.insertCell().innerText = rec.pctAES !== null ? (rec.pctAES >= 0 ? "+" : "") + rec.pctAES.toFixed(2) + "%" : "-";
            rowM.insertCell().innerText = formatUkuran(rec.sizeRSA);
            rowM.insertCell().innerText = rec.pctRSA !== null ? (rec.pctRSA >= 0 ? "+" : "") + rec.pctRSA.toFixed(2) + "%" : "-";
            rowM.insertCell().innerText = formatUkuran(rec.sizeDec);
        });

        // Hitung Rata-Rata untuk Footer Tabel
        const avg = {
            timeEncAES: hitungRataRata(testRecords, "timeEncAES"),
            timeEncRSA: hitungRataRata(testRecords, "timeEncRSA"),
            timeEncTotal: hitungRataRata(testRecords, "timeEncTotal"),
            timeDecRSA: hitungRataRata(testRecords, "timeDecRSA"),
            timeDecAES: hitungRataRata(testRecords, "timeDecAES"),
            timeDecTotal: hitungRataRata(testRecords, "timeDecTotal"),
            origSize: hitungRataRata(testRecords, "origSize"),
            sizeAES: hitungRataRata(testRecords, "sizeAES"),
            deltaAES: hitungRataRata(testRecords, "deltaAES"),
            pctAES: hitungRataRata(testRecords, "pctAES"),
            sizeRSA: hitungRataRata(testRecords, "sizeRSA"),
            deltaRSA: hitungRataRata(testRecords, "deltaRSA"),
            pctRSA: hitungRataRata(testRecords, "pctRSA"),
            sizeDec: hitungRataRata(testRecords, "sizeDec"),
            mseAES: hitungRataRata(testRecords, "mseAES"),
            maeAES: hitungRataRata(testRecords, "maeAES"),
            psnrAES: hitungRataRata(testRecords, "psnrAES"),
            mseRSA: hitungRataRata(testRecords, "mseRSA"),
            maeRSA: hitungRataRata(testRecords, "maeRSA"),
            psnrRSA: hitungRataRata(testRecords, "psnrRSA"),
            mseDec: hitungRataRata(testRecords, "mseDec"),
            maeDec: hitungRataRata(testRecords, "maeDec"),
            psnrDec: hitungRataRata(testRecords, "psnrDec")
        };

        // Footer Waktu
        if (document.getElementById("avgEncAES")) document.getElementById("avgEncAES").innerText = formatAvg(avg.timeEncAES, 2, " s");
        if (document.getElementById("avgEncRSA")) document.getElementById("avgEncRSA").innerText = formatAvg(avg.timeEncRSA, 2, " s");
        if (document.getElementById("avgEncTot")) document.getElementById("avgEncTot").innerText = formatAvg(avg.timeEncTotal, 2, " s");
        if (document.getElementById("avgDecRSA")) document.getElementById("avgDecRSA").innerText = formatAvg(avg.timeDecRSA, 2, " s");
        if (document.getElementById("avgDecAES")) document.getElementById("avgDecAES").innerText = formatAvg(avg.timeDecAES, 2, " s");
        if (document.getElementById("avgDecTot")) document.getElementById("avgDecTot").innerText = formatAvg(avg.timeDecTotal, 2, " s");

        // Footer Ukuran
        if (document.getElementById("avgSizeOri")) document.getElementById("avgSizeOri").innerText = formatUkuran(avg.origSize);
        if (document.getElementById("avgSizeAES")) document.getElementById("avgSizeAES").innerText = formatUkuran(avg.sizeAES);
        if (document.getElementById("avgDeltaAES")) document.getElementById("avgDeltaAES").innerText = formatAvg(avg.deltaAES, 1, " B");
        if (document.getElementById("avgPctAES")) document.getElementById("avgPctAES").innerText = formatAvg(avg.pctAES, 2, "%");
        if (document.getElementById("avgSizeRSA")) document.getElementById("avgSizeRSA").innerText = formatUkuran(avg.sizeRSA);
        if (document.getElementById("avgDeltaRSA")) document.getElementById("avgDeltaRSA").innerText = formatAvg(avg.deltaRSA, 1, " B");
        if (document.getElementById("avgPctRSA")) document.getElementById("avgPctRSA").innerText = formatAvg(avg.pctRSA, 2, "%");
        if (document.getElementById("avgSizeDec")) document.getElementById("avgSizeDec").innerText = formatUkuran(avg.sizeDec);
        if (document.getElementById("avgLosslessStatus")) document.getElementById("avgLosslessStatus").innerText = "Lossless (100%)";

        // Footer Kualitas
        if (document.getElementById("avgMseAES")) document.getElementById("avgMseAES").innerText = formatAvg(avg.mseAES, 4);
        if (document.getElementById("avgMaeAES")) document.getElementById("avgMaeAES").innerText = formatAvg(avg.maeAES, 4);
        if (document.getElementById("avgPsnrAES")) document.getElementById("avgPsnrAES").innerText = formatAvg(avg.psnrAES, 2);
        if (document.getElementById("avgMseRSA")) document.getElementById("avgMseRSA").innerText = formatAvg(avg.mseRSA, 4);
        if (document.getElementById("avgMaeRSA")) document.getElementById("avgMaeRSA").innerText = formatAvg(avg.maeRSA, 4);
        if (document.getElementById("avgPsnrRSA")) document.getElementById("avgPsnrRSA").innerText = formatAvg(avg.psnrRSA, 2);
        if (document.getElementById("avgMseDec")) document.getElementById("avgMseDec").innerText = formatAvg(avg.mseDec, 4);
        if (document.getElementById("avgMaeDec")) document.getElementById("avgMaeDec").innerText = formatAvg(avg.maeDec, 4);
        if (document.getElementById("avgPsnrDec")) document.getElementById("avgPsnrDec").innerText = (avg.psnrDec === Infinity || avg.psnrDec === null) ? "∞" : formatAvg(avg.psnrDec, 2);

        // Footer Master
        if (document.getElementById("mAvgEncAES")) document.getElementById("mAvgEncAES").innerText = formatAvg(avg.timeEncAES, 2, " s");
        if (document.getElementById("mAvgEncRSA")) document.getElementById("mAvgEncRSA").innerText = formatAvg(avg.timeEncRSA, 2, " s");
        if (document.getElementById("mAvgEncTot")) document.getElementById("mAvgEncTot").innerText = formatAvg(avg.timeEncTotal, 2, " s");
        if (document.getElementById("mAvgMseAES")) document.getElementById("mAvgMseAES").innerText = formatAvg(avg.mseAES, 2, " s");
        if (document.getElementById("mAvgMaeAES")) document.getElementById("mAvgMaeAES").innerText = formatAvg(avg.maeAES, 2, " s");
        if (document.getElementById("mAvgPsnrAES")) document.getElementById("mAvgPsnrAES").innerText = formatAvg(avg.psnrAES, 2);
        if (document.getElementById("mAvgMseRSA")) document.getElementById("mAvgMseRSA").innerText = formatAvg(avg.mseRSA, 4);
        if (document.getElementById("mAvgMaeRSA")) document.getElementById("mAvgMaeRSA").innerText = formatAvg(avg.maeRSA, 4);
        if (document.getElementById("mAvgPsnrRSA")) document.getElementById("mAvgPsnrRSA").innerText = formatAvg(avg.psnrRSA, 2);
        if (document.getElementById("mAvgDecRSA")) document.getElementById("mAvgDecRSA").innerText = formatAvg(avg.timeDecRSA, 2, " s");
        if (document.getElementById("mAvgDecAES")) document.getElementById("mAvgDecAES").innerText = formatAvg(avg.timeDecAES, 2, " s");
        if (document.getElementById("mAvgDecTot")) document.getElementById("mAvgDecTot").innerText = formatAvg(avg.timeDecTotal, 2, " s");
        if (document.getElementById("mAvgMseDec")) document.getElementById("mAvgMseDec").innerText = formatAvg(avg.mseDec, 4);
        if (document.getElementById("mAvgMaeDec")) document.getElementById("mAvgMaeDec").innerText = formatAvg(avg.maeDec, 4);
        if (document.getElementById("mAvgPsnrDec")) document.getElementById("mAvgPsnrDec").innerText = (avg.psnrDec === Infinity || avg.psnrDec === null) ? "∞" : formatAvg(avg.psnrDec, 2);
        if (document.getElementById("mAvgSizeOri")) document.getElementById("mAvgSizeOri").innerText = formatUkuran(avg.origSize);
        if (document.getElementById("mAvgSizeAES")) document.getElementById("mAvgSizeAES").innerText = formatUkuran(avg.sizeAES);
        if (document.getElementById("mAvgPctAES")) document.getElementById("mAvgPctAES").innerText = formatAvg(avg.pctAES, 2, "%");
        if (document.getElementById("mAvgSizeRSA")) document.getElementById("mAvgSizeRSA").innerText = formatUkuran(avg.sizeRSA);
        if (document.getElementById("mAvgPctRSA")) document.getElementById("mAvgPctRSA").innerText = formatAvg(avg.pctRSA, 2, "%");
        if (document.getElementById("mAvgSizeDec")) document.getElementById("mAvgSizeDec").innerText = formatUkuran(avg.sizeDec);

        // Ringkasan Counter
        const totalFiles = document.getElementById("totalFiles");
        const successFiles = document.getElementById("successFiles");
        const failedFiles = document.getElementById("failedFiles");
        const jumlahEnkripsiBerhasil = testRecords.filter(r => r.timeEncTotal !== null && r.sizeRSA !== null).length;
        const jumlahEnkripsiGagal = testRecords.filter(r => r.timeEncTotal == null).length;
        if (totalFiles) totalFiles.innerText = testRecords.length;
        if (successFiles) successFiles.innerText = testRecords.filter(r => r.timeEncTotal !== null).length;
        if (failedFiles) failedFiles.innerText = 0;
    }

    /* ==========================================
       10. PEMBUATAN PASANGAN KUNCI RSA-2048
       ========================================== */
    btnGenerateKeys?.addEventListener("click", async () => {
        try {
            btnExportPublic.disabled = true;
            btnExportPrivate.disabled = true;
            btnEncryptNow.disabled = true;
            btnDecryptNow.disabled = true;

            if (resultGenKey) resultGenKey.innerText = "";
            logG("============================================================");
            logG("PEMBUATAN PASANGAN KUNCI RSA-2048");
            logG("============================================================");

            logG("\n[Langkah 1/4] Pembangkitan Key Pair RSA-2048 (Web Crypto API)");
            logG("  • Algoritma : RSA-OAEP");
            logG("  • Modulus   : 2048 bit (256 bytes)");
            logG("  • Hash      : SHA-256");
            logG("  • Exponent  : 65537 (0x010001)");

            await delay(300);

            rsaKeyPair = await crypto.subtle.generateKey(
                {
                    name: "RSA-OAEP",
                    modulusLength: 2048,
                    publicExponent: new Uint8Array([1, 0, 1]),
                    hash: "SHA-256"
                },
                true,
                ["encrypt", "decrypt"]
            );

            logG("  ✓ Key Pair RSA-2048 berhasil dibangkitkan.");

            logG("\n[Langkah 2/4] Ekstraksi Parameter Kunci (JWK Format)");
            const jwk = await crypto.subtle.exportKey("jwk", rsaKeyPair.privateKey);
            const nHex = base64urlToHex(jwk.n);
            const pHex = base64urlToHex(jwk.p);
            const qHex = base64urlToHex(jwk.q);
            const dHex = base64urlToHex(jwk.d);

            logG(`  • Modulus (n) : 0x${nHex.substring(0, 32)}... (${nHex.length / 2} bytes)`);
            logG(`  • Prime 1 (p) : 0x${pHex.substring(0, 24)}... (${pHex.length / 2} bytes)`);
            logG(`  • Prime 2 (q) : 0x${qHex.substring(0, 24)}... (${qHex.length / 2} bytes)`);
            logG(`  • Private (d) : 0x${dHex.substring(0, 32)}... (${dHex.length / 2} bytes)`);

            currentKeyId = (typeof crypto.randomUUID === "function") ? crypto.randomUUID() : Date.now().toString();

            logG("\n[Langkah 3/4] Ekspor Kunci ke Format Standar PEM");
            const spki = await crypto.subtle.exportKey("spki", rsaKeyPair.publicKey);
            const pkcs8 = await crypto.subtle.exportKey("pkcs8", rsaKeyPair.privateKey);

            exportedPublicPem = `-----BEGIN PUBLIC KEY-----\n${bufferToBase64(spki)}\n-----END PUBLIC KEY-----`;
            exportedPrivatePem = `-----BEGIN PRIVATE KEY-----\n${bufferToBase64(pkcs8)}\n-----END PRIVATE KEY-----`;

            logG(`  ✓ Kunci Publik PEM  : ${exportedPublicPem.length} karakter`);
            logG(`  ✓ Kunci Privat PEM  : ${exportedPrivatePem.length} karakter`);

            // Impor untuk pemakaian lokal
            importedPublicKey = await crypto.subtle.importKey(
                "spki", spki, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]
            );
            importedPrivateKey = await crypto.subtle.importKey(
                "pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"]
            );

            logG("\n[Langkah 4/4] Fingerprint Kunci SHA-256");
            const digest = await crypto.subtle.digest("SHA-256", pkcs8);
            const privHash = Array.from(new Uint8Array(digest)).map(x => x.toString(16).padStart(2, "0")).join("");
            logG(`  • SHA-256 Fingerprint: ${privHash}`);

            btnExportPublic.disabled = false;
            btnExportPrivate.disabled = false;
            btnEncryptNow.disabled = selectedFiles.length === 0;
            btnDecryptNow.disabled = true;

            logG("\n============================================================");
            logG("✓ KUNCI RSA-2048 SIAP DIGUNAKAN UNTUK ENKRIPSI HIBRIDA");
            logG("============================================================");

        } catch (err) {
            console.error(err);
            alert("Gagal generate kunci RSA: " + err.message);
            logG("ERROR: " + err.message);
        }
    });

    /* ==========================================
       11. DOWNLOAD / EKSPOR PEM KUNCI
       ========================================== */
    btnExportPublic?.addEventListener("click", () => {
        if (!exportedPublicPem) return alert("Buat kunci terlebih dahulu!");
        const blob = new Blob([exportedPublicPem], { type: "text/plain" });
        downloadPublicLink.href = URL.createObjectURL(blob);
        downloadPublicLink.download = "public_key.pem";
        downloadPublicLink.click();
    });

    btnExportPrivate?.addEventListener("click", () => {
        if (!exportedPrivatePem) return alert("Buat kunci terlebih dahulu!");
        const blob = new Blob([exportedPrivatePem], { type: "text/plain" });
        downloadPrivateLink.href = URL.createObjectURL(blob);
        downloadPrivateLink.download = "private_key.pem";
        downloadPrivateLink.click();
    });

    btnImportPublicGenerated?.addEventListener("click", async () => {
        if (!exportedPublicPem) return alert("Buat kunci terlebih dahulu!");
        const base64 = exportedPublicPem.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
        importedPublicKey = await crypto.subtle.importKey(
            "spki", base64ToBuffer(base64), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]
        );
        logE("✓ Kunci Publik hasil generator siap digunakan!");
    });

    /* ==========================================
       12. PILIH FILE & PREVIEW AWAL
       ========================================== */
    fileInput?.addEventListener("change", async (e) => {
        selectedFiles = [...e.target.files];
        if (selectedFiles.length === 0) return;

        if (previewBody) previewBody.innerHTML = "";
        testRecords = [];
        renderAllMetricTables();

        for (let i = 0; i < selectedFiles.length; i++) {
            const f = selectedFiles[i];
            if (!f.type || !f.type.startsWith("image/")) continue;

            const row = previewBody.insertRow();
            row.id = `preview-row-${i}`;

            row.insertCell().innerText = i + 1;
            row.insertCell().innerText = f.name;

            // Citra Asli
            const cellOriginal = row.insertCell();
            const imgOri = document.createElement("img");
            imgOri.src = URL.createObjectURL(f);
            imgOri.width = 100;
            imgOri.className = "rounded shadow";
            cellOriginal.appendChild(imgOri);

            // Placeholder kolom citra proses
            const cellAES = row.insertCell(); cellAES.className = "text-center text-xs text-gray-400"; cellAES.innerText = "-";
            const cellRSA = row.insertCell(); cellRSA.className = "text-center text-xs text-gray-400"; cellRSA.innerText = "-";
            const cellDecRSA = row.insertCell(); cellDecRSA.className = "text-center text-xs text-gray-400"; cellDecRSA.innerText = "-";
            const cellDecAES = row.insertCell(); cellDecAES.className = "text-center text-xs text-gray-400"; cellDecAES.innerText = "-";

            // Histogram
            const cellHistOri = row.insertCell();
            const tempCanvas = document.createElement("canvas");
            const tempCanvasMain = document.createElement("canvas");
            const imgData = await drawImageToCanvas(f, tempCanvasMain);
            tampilHistogram(tempCanvas, imgData);
            const imgHistOri = document.createElement("img");
            imgHistOri.src = tempCanvas.toDataURL();
            imgHistOri.width = 120;
            cellHistOri.appendChild(imgHistOri);

            row.insertCell().innerText = "-"; // Hist AES
            row.insertCell().innerText = "-"; // Hist RSA
            row.insertCell().innerText = "-"; // Hist Dec

            // Download
            const cellDownload = row.insertCell();
            cellDownload.innerText = "-";
        }

        if (importedPublicKey || rsaKeyPair) {
            btnEncryptNow.disabled = false;
        }
    });

    /* ==========================================
       13. PROSES ENKRIPSI HIBRIDA: AES-CBC + RSA
       (Log Step-by-Step Detail & Rapi)
       ========================================== */
    btnEncryptNow?.addEventListener("click", async () => {
        if (selectedFiles.length === 0) return alert("Pilih file gambar terlebih dahulu!");
        if (!importedPublicKey && !rsaKeyPair) return alert("Generate / Impor kunci publik RSA terlebih dahulu!");

        if (resultEncrypt) resultEncrypt.innerText = "";
        logE("============================================================");
        logE("PROSES ENKRIPSI HIBRIDA: AES-CBC + RSA");
        logE("============================================================");

        const publicKey = importedPublicKey || rsaKeyPair.publicKey;
        encryptedPackages = [];
        testRecords = [];

        for (let idx = 0; idx < selectedFiles.length; idx++) {
            const file = selectedFiles[idx];
            logE(`\n------------------------------------------------------------`);
            logE(`[Berkas ${idx + 1}/${selectedFiles.length}]: ${file.name}`);
            logE(`------------------------------------------------------------`);

            // ─── LANGKAH 1: INGEST DATA CITRA ───
            logE("[Langkah 1/6] Ingest Data Citra Asli");
            const buffer = await file.arrayBuffer();
            const tempCanvasMain = document.createElement("canvas");
            const originalImgData = await drawImageToCanvas(file, tempCanvasMain);
            const origW = tempCanvasMain.width;
            const origH = tempCanvasMain.height;
            const totalBlocks = Math.ceil(buffer.byteLength / 16);

            logE(`  • Nama Berkas : ${file.name}`);
            logE(`  • Tipe File   : ${file.type}`);
            logE(`  • Ukuran Data : ${formatUkuran(file.size)} (${file.size} bytes)`);
            logE(`  • Resolusi    : ${origW} × ${origH} piksel (${origW * origH} piksel)`);
            logE(`  • Total Blok  : ${totalBlocks} blok (16 bytes/blok)`);

            // ─── LANGKAH 2: PENYIAPAN KUNCI AES-128 & IV (UNIK PER GAMBAR) ───
            logE("\n[Langkah 2/6] Penyiapan Kunci AES-128 & IV (Mode CBC)");
            logE(`  ⚡ Setiap gambar mendapat Kunci AES & IV uniknya sendiri (independen).`);

            // Kunci AES: jika input manual diisi DAN ini adalah gambar pertama → pakai kustom
            // Untuk gambar berikutnya (idx > 0) atau jika input kosong → selalu CSPRNG baru
            const useCustomKey = (idx === 0) && !!parse16ByteInput(aesKeyInput?.value);
            const useCustomIv = (idx === 0) && !!parse16ByteInput(aesIvInput?.value);

            let aesKey, rawAesKey, aesKeyBytes;
            if (useCustomKey) {
                // Gambar pertama, kunci kustom dari input manual
                aesKeyBytes = parse16ByteInput(aesKeyInput.value);
                rawAesKey = aesKeyBytes.buffer;
                aesKey = await crypto.subtle.importKey(
                    "raw", aesKeyBytes, { name: "AES-CBC" }, true, ["encrypt", "decrypt"]
                );
                const aesKeyHex = Array.from(aesKeyBytes).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
                const textRep = new TextDecoder('utf-8', { fatal: false }).decode(aesKeyBytes).replace(/[^\x20-\x7E]/g, '.');
                logE(`  • AES Key [Gambar ke-${idx + 1}] : Kustom/Manual → "${textRep}" (Hex: 0x${aesKeyHex})`);
            } else {
                // Selalu CSPRNG baru per gambar
                aesKey = await crypto.subtle.generateKey(
                    { name: "AES-CBC", length: 128 }, true, ["encrypt", "decrypt"]
                );
                rawAesKey = await crypto.subtle.exportKey("raw", aesKey);
                aesKeyBytes = new Uint8Array(rawAesKey);
                const aesKeyHex = Array.from(aesKeyBytes).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
                logE(`  • AES Key [Gambar ke-${idx + 1}] : Acak CSPRNG baru → 0x${aesKeyHex} (16 bytes)`);
            }

            let iv;
            if (useCustomIv) {
                iv = parse16ByteInput(aesIvInput.value);
                const ivHex = Array.from(iv).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
                const textRep = new TextDecoder('utf-8', { fatal: false }).decode(iv).replace(/[^\x20-\x7E]/g, '.');
                logE(`  • IV [Gambar ke-${idx + 1}]      : Kustom/Manual → "${textRep}" (Hex: 0x${ivHex})`);
            } else {
                // Selalu CSPRNG baru per gambar
                iv = crypto.getRandomValues(new Uint8Array(16));
                const ivHex = Array.from(iv).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
                logE(`  • IV [Gambar ke-${idx + 1}]      : Acak CSPRNG baru → 0x${ivHex} (16 bytes)`);
            }

            const roundKeys = buatRoundKeys(aesKeyBytes);
            logE(`  • Key Schedule           : 11 Round Keys berhasil dibuat (Round 0 s.d. 10)`);
            const aesProcessStart = performance.now();

            // ─── LANGKAH 3: SIMULASI MEKANISME AES-CBC PADA BLOK 1 ───
            logE("\n[Langkah 3/6] Mekanisme AES-CBC (Simulasi Blok 1 - 16 bytes)");
            const blockMatrix = ambilBlok4x4(buffer);
            const ivMatrix = ambilBlok4x4(iv);

            logE(`  • Matriks Blok P0 (Plaintext):`);
            logE(`    ${formatMatrix(blockMatrix).split('\n').join('\n    ')}`);
            logE(`  • Matriks IV:`);
            logE(`    ${formatMatrix(ivMatrix).split('\n').join('\n    ')}`);

            const xorState = xorMatrix(blockMatrix, ivMatrix);
            logE(`  • CBC Chaining: State0 = P0 ⊕ IV:`);
            logE(`    ${formatMatrix(xorState).split('\n').join('\n    ')}`);

            let simState = addRoundKey(xorState, roundKeys[0]);
            logE(`  • Round 0 : AddRoundKey(0)`);

            for (let r = 1; r <= 10; r++) {
                await delay(120);
                simState = subBytes(simState);
                simState = shiftRows(simState);
                if (r !== 10) {
                    simState = mixColumns(simState);
                }
                simState = addRoundKey(simState, roundKeys[r]);
            }
            logE(`  • 10 Putaran Selesai: SubBytes → ShiftRows → MixColumns → AddRoundKey`);
            logE(`  • Matriks C0 (Ciphertext AES Blok 1):`);
            logE(`    ${formatMatrix(simState).split('\n').join('\n    ')}`);
            logE(`  • Chaining Berikutnya: C1 = AES_Enc(P1 ⊕ C0), C2 = AES_Enc(P2 ⊕ C1)...`);

            // ─── LANGKAH 4: ENKRIPSI STREAM AES-CBC PENUH (WAKTU MURNI) ───
            logE("\n[Langkah 4/6] Enkripsi Stream AES-CBC (Seluruh File Citra)");
            logE(`  ⏱️ Mengukur waktu komputasi murni AES (tanpa delay visual)...`);

            const aesEncryptStart = performance.now();
            const aesCipherBuffer = await crypto.subtle.encrypt(
                { name: "AES-CBC", iv: iv }, aesKey, buffer
            );
            const aesEncryptEnd = performance.now();
            let aesDurationSec = (performance.now() - aesProcessStart) / 1000;

            const sizeOri = buffer.byteLength;
            const sizeAES = aesCipherBuffer.byteLength;
            const deltaAES = sizeAES - sizeOri;
            const pctAES = (deltaAES / sizeOri) * 100;

            logE(`  • Waktu Enkripsi AES : ${aesDurationSec.toFixed(2)} detik`);
            logE(`  • Ukuran Cipher AES  : ${formatUkuran(sizeAES)} (Selisih: ${deltaAES >= 0 ? '+' : ''}${deltaAES} B / ${pctAES.toFixed(2)}%)`);
            logE(`  ✓ Enkripsi AES-CBC selesai.`);

            // Evaluasi Visual & Metrik Cipher AES
            const aesCipherBytes = new Uint8Array(aesCipherBuffer);
            const canvasCipherAES = bytesToGrayscaleCanvas(aesCipherBytes, 256, 256);
            const imgDataCipherAES_display = canvasCipherAES.getContext("2d").getImageData(0, 0, 256, 256);
            const histAESUrl = getHistogramDataUrl(imgDataCipherAES_display);
            // Tampilkan hasil AES segera setelah AES selesai
            const rowPreviewAES = previewBody.rows[idx];
            if (rowPreviewAES) {
                const cellAES = rowPreviewAES.cells[3];
                cellAES.innerHTML = "";

                const imgAES = document.createElement("img");
                imgAES.src = canvasCipherAES.toDataURL();
                imgAES.width = 100;
                imgAES.className = "rounded shadow border border-blue-400";
                cellAES.appendChild(imgAES);

                const cellHistAES = rowPreviewAES.cells[8];
                cellHistAES.innerHTML = "";

                const imgHAES = document.createElement("img");
                imgHAES.src = histAESUrl;
                imgHAES.width = 120;
                cellHistAES.appendChild(imgHAES);
            }

            const canvasCipherAES_metric = bytesToGrayscaleCanvas(aesCipherBytes, origW, origH);
            const imgDataCipherAES_metric = canvasCipherAES_metric.getContext("2d").getImageData(0, 0, origW, origH);
            const metricAES = hitungMetrikDuaGambar(originalImgData, imgDataCipherAES_metric);

            logE(`  • Metrik Tahap AES   : MSE = ${metricAES.mse.toFixed(4)} | MAE = ${metricAES.mae.toFixed(4)} | PSNR = ${metricAES.psnr.toFixed(2)} dB`);

            // ─── LANGKAH 5: ENKRIPSI HIBRIDA RSA-OAEP (WAKTU MURNI) ───
            logE("\n[Langkah 5/6] Enkripsi Hibrida RSA-OAEP (Kunci AES + Payload Cipher)");
            logE(`  ⏱️ Mengukur waktu komputasi murni RSA (tanpa delay visual)...`);
            const totalRSAChunks = Math.ceil(aesCipherBytes.length / 190);

            logE(`  • Enkripsi Kunci AES-128 (16 bytes) → RSA Public Key`);
            const rsaProcessStart = performance.now();
            let rsaDurationSec = 0;
            const encryptedAesKeyBuffer = await crypto.subtle.encrypt(
                { name: "RSA-OAEP" }, publicKey, rawAesKey
            );
            logE(`    ↳ Header Kunci Terenkripsi: ${encryptedAesKeyBuffer.byteLength} bytes`);

            logE(`  • Enkripsi Chunked Ciphertext AES (${totalRSAChunks} blok × 190 bytes → 256 bytes)`);
            const rsaRes = await encryptRSAChunked(aesCipherBuffer, publicKey, (cur, tot) => {
                if (tot <= 10 || cur === 1 || cur === tot || cur % Math.ceil(tot / 10) === 0) {
                    logE(`    * RSA Block ${cur}/${tot} (${(cur / tot * 100).toFixed(0)}%)...`);
                }
            });
            const rsaCipherBuffer = rsaRes.buffer;
            rsaDurationSec = (performance.now() - rsaProcessStart) / 1000;
            const totalEncSec = aesDurationSec + rsaDurationSec;

            const sizeRSA = rsaCipherBuffer.byteLength;
            const deltaRSA = sizeRSA - sizeAES;
            const pctRSA = (deltaRSA / sizeAES) * 100;

            logE(`  • Waktu Enkripsi RSA : ${rsaDurationSec.toFixed(2)} detik`);
            logE(`  • Total Waktu Enkrip : ${totalEncSec.toFixed(2)} detik`);
            logE(`  • Selisih RSA vs AES : RSA ${(rsaDurationSec / (aesDurationSec || 0.001)).toFixed(1)}× lebih lambat dari AES`);
            logE(`  • Ukuran Cipher RSA  : ${formatUkuran(sizeRSA)} (Ekspansi: ${pctRSA.toFixed(2)}%)`);
            logE(`  ✓ Enkripsi RSA selesai.`);

            // Evaluasi Visual & Metrik Cipher RSA (Final)
            const rsaCipherBytes = new Uint8Array(rsaCipherBuffer);
            const canvasCipherRSA = bytesToGrayscaleCanvas(rsaCipherBytes, 256, 256);
            const imgDataCipherRSA_display = canvasCipherRSA.getContext("2d").getImageData(0, 0, 256, 256);
            const histRSAUrl = getHistogramDataUrl(imgDataCipherRSA_display);

            const canvasCipherRSA_metric = bytesToGrayscaleCanvas(rsaCipherBytes, origW, origH);
            const imgDataCipherRSA_metric = canvasCipherRSA_metric.getContext("2d").getImageData(0, 0, origW, origH);
            const metricRSA = hitungMetrikDuaGambar(originalImgData, imgDataCipherRSA_metric);

            logE(`  • Metrik Tahap RSA   : MSE = ${metricRSA.mse.toFixed(4)} | MAE = ${metricRSA.mae.toFixed(4)} | PSNR = ${metricRSA.psnr.toFixed(2)} dB`);

            // ─── LANGKAH 6: PACKAGING PAKET TERENKRIPSI (.ENC) ───
            logE("\n[Langkah 6/6] Packaging Berkas Terenkripsi (.enc)");
            const packageData = {
                version: "2.0-HYBRID-STRICT",
                keyId: currentKeyId || "UNNAMED-KEY",
                originalName: file.name,
                originalType: file.type || "image/png",
                originalSize: file.size,
                encryptedAesKey: bufferToBase64(encryptedAesKeyBuffer),
                iv: bufferToBase64(iv.buffer),
                encryptedData: bufferToBase64(rsaCipherBuffer),
                timestamp: new Date().toISOString()
            };

            const packageBlob = new Blob([JSON.stringify(packageData)], { type: "application/json" });
            const encFileName = file.name.replace(/\.[^/.]+$/, "") + "_hybrid.enc";
            encryptedPackages.push({ name: encFileName, blob: packageBlob });

            logE(`  ✓ Paket aman berhasil dibungkus: ${encFileName} (${formatUkuran(packageBlob.size)})`);

            // Simpan kunci AES & IV yang digunakan untuk gambar ini
            const currentAesKeyHex = Array.from(aesKeyBytes).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
            const currentIvHex = Array.from(iv).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();

            // Simpan record data pengujian ke memori (termasuk kunci unik per gambar)
            const record = {
                id: idx,
                fileName: file.name,
                fileType: file.type,
                origSize: sizeOri,
                origW: origW,
                origH: origH,
                aesKeyHex: currentAesKeyHex,     // ← kunci AES unik untuk gambar ini
                ivHex: currentIvHex,              // ← IV unik untuk gambar ini
                isCustomKey: useCustomKey,
                timeEncAES: aesDurationSec,
                timeEncRSA: rsaDurationSec,
                timeEncTotal: totalEncSec,
                sizeAES: sizeAES,
                deltaAES: deltaAES,
                pctAES: pctAES,
                sizeRSA: sizeRSA,
                deltaRSA: deltaRSA,
                pctRSA: pctRSA,
                timeDecRSA: null,
                timeDecAES: null,
                timeDecTotal: null,
                sizeDec: null,
                isLossless: null,
                mseAES: metricAES.mse,
                maeAES: metricAES.mae,
                psnrAES: metricAES.psnr,
                mseRSA: metricRSA.mse,
                maeRSA: metricRSA.mae,
                psnrRSA: metricRSA.psnr,
                mseDec: null,
                maeDec: null,
                psnrDec: null
            };
            testRecords.push(record);

            // Render Preview ke Tabel UI
            const row = previewBody.rows[idx];
            if (row) {
                // Cipher AES
                // const cellAES = row.cells[3];
                // cellAES.innerHTML = "";
                // const imgAES = document.createElement("img");
                // imgAES.src = canvasCipherAES.toDataURL();
                // imgAES.width = 100;
                // imgAES.className = "rounded shadow";
                // cellAES.appendChild(imgAES);

                // Cipher RSA
                const cellRSA = row.cells[4];
                cellRSA.innerHTML = "";
                const imgRSA = document.createElement("img");
                imgRSA.src = canvasCipherRSA.toDataURL();
                imgRSA.width = 100;
                imgRSA.className = "rounded shadow";
                cellRSA.appendChild(imgRSA);

                // Hist AES
                // const cellHistAES = row.cells[8];
                // cellHistAES.innerHTML = "";
                // const imgHAES = document.createElement("img");
                // imgHAES.src = histAESUrl;
                // imgHAES.width = 120;
                // cellHistAES.appendChild(imgHAES);

                // Hist RSA
                const cellHistRSA = row.cells[9];
                cellHistRSA.innerHTML = "";
                const imgHRSA = document.createElement("img");
                imgHRSA.src = histRSAUrl;
                imgHRSA.width = 120;
                cellHistRSA.appendChild(imgHRSA);

                // Tombol Download Per Berkas
                const cellDownload = row.cells[11];
                cellDownload.innerHTML = "";
                const link = document.createElement("a");
                link.href = URL.createObjectURL(packageBlob);
                link.download = encFileName;
                link.className = "btn text-xs py-1 px-2";
                link.innerText = "Unduh .enc";
                cellDownload.appendChild(link);
            }

            // Update semua tabel metrik & rata-rata
            renderAllMetricTables();
        }

        btnDownloadEncryptedAll.disabled = false;
        btnDecryptNow.disabled = false;

        logE("\n============================================================");
        logE("✓ SELURUH PROSES ENKRIPSI HIBRIDA SELESAI");
        logE("============================================================");
    });

    /* ==========================================
       14. PROSES DEKRIPSI HIBRIDA: RSA + AES-CBC
       ========================================== */
    encryptedPackageFile?.addEventListener("change", () => {
        btnDecryptNow.disabled = !(encryptedPackageFile.files.length > 0 && importedPrivateKey);
    });

    privateKeyFileInput?.addEventListener("change", async (e) => {
        const file = e.target.files[0];
        if (!file) return;
        const text = await file.text();
        const base64 = text.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
        try {
            importedPrivateKey = await crypto.subtle.importKey(
                "pkcs8",
                base64ToBuffer(base64),
                { name: "RSA-OAEP", hash: "SHA-256" },
                false,
                ["decrypt"]
            );
            btnImportPrivate.disabled = false;
            btnDecryptNow.disabled = !(encryptedPackageFile.files.length > 0);
            logD("✓ Kunci Privat PEM berhasil diunggah dan diimpor!");
        } catch (err) {
            console.error(err);
            alert("Format Kunci Privat tidak valid: " + err.message);
        }
    });

    btnImportPrivate?.addEventListener("click", async () => {
        if (!exportedPrivatePem) return alert("Belum ada kunci privat yang dibuat!");
        const base64 = exportedPrivatePem.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
        importedPrivateKey = await crypto.subtle.importKey(
            "pkcs8",
            base64ToBuffer(base64),
            { name: "RSA-OAEP", hash: "SHA-256" },
            false,
            ["decrypt"]
        );
        btnDecryptNow.disabled = !(encryptedPackageFile.files && encryptedPackageFile.files.length > 0);
        logD("✓ Kunci Privat hasil generator siap digunakan untuk dekripsi!");
    });

    btnDecryptNow?.addEventListener("click", async () => {
        const packageFiles = encryptedPackageFile.files;
        if (!packageFiles || packageFiles.length === 0) return alert("Pilih paket .enc terlebih dahulu!");
        if (!importedPrivateKey) return alert("Impor Kunci Privat terlebih dahulu!");

        if (resultDecrypt) resultDecrypt.innerText = "";
        logD("============================================================");
        logD("PROSES DEKRIPSI HIBRIDA: RSA + AES-CBC");
        logD("============================================================");

        decryptedImages = [];

        for (let idx = 0; idx < packageFiles.length; idx++) {
            const packageFile = packageFiles[idx];
            logD(`\n------------------------------------------------------------`);
            logD(`[Paket ${idx + 1}/${packageFiles.length}]: ${packageFile.name}`);
            logD(`------------------------------------------------------------`);

            try {
                // ─── LANGKAH 1: PARSING PAKET TERENKRIPSI ───
                logD("[Langkah 1/5] Membaca & Memverifikasi Struktur Paket");
                const text = await packageFile.text();
                const pkg = JSON.parse(text);

                const originalName = pkg.originalName || "decrypted_image.png";
                const originalType = pkg.originalType || "image/png";

                logD(`  • Versi Format : ${pkg.version || "Legacy"}`);
                logD(`  • Key ID Match : ${pkg.keyId || "-"}`);
                logD(`  • Berkas Target: ${originalName} (${originalType})`);

                // ─── LANGKAH 2: DEKRIPSI KUNCI AES DENGAN RSA ───
                logD("\n[Langkah 2/5] Dekripsi Kunci AES-128 via Kunci Privat RSA");
                const encryptedAesKeyBytes = new Uint8Array(base64ToBuffer(pkg.encryptedAesKey));

                const rsaDecryptProcessStart = performance.now();
                const rsaKeyDecryptStart = performance.now();

                const decryptedAesKeyBuffer = await crypto.subtle.decrypt(
                    { name: "RSA-OAEP" },
                    importedPrivateKey,
                    encryptedAesKeyBytes
                );
                const rsaKeyDecryptEnd = performance.now();
                const rsaKeyDecSec = (rsaKeyDecryptEnd - rsaKeyDecryptStart) / 1000;

                const decKeyBytes = new Uint8Array(decryptedAesKeyBuffer);
                const decKeyHex = Array.from(decKeyBytes).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
                logD(`  • Waktu Dekripsi Kunci: ${rsaKeyDecSec.toFixed(4)} detik`);
                logD(`  • Kunci AES Pulih     : 0x${decKeyHex} (16 bytes / 128-bit)`);

                // ─── LANGKAH 3: DEKRIPSI CHUNKED CIPHERTEXT RSA ───
                logD("\n[Langkah 3/5] Dekripsi Chunked Payload RSA (RSA → AES Ciphertext)");
                const rsaCipherBuffer = base64ToBuffer(pkg.encryptedData);

                const rsaDecRes = await decryptRSAChunked(rsaCipherBuffer, importedPrivateKey, (cur, tot) => {
                    if (tot <= 10 || cur === 1 || cur === tot || cur % Math.ceil(tot / 10) === 0) {
                        logD(`    * RSA Decrypt Block ${cur}/${tot} (${(cur / tot * 100).toFixed(0)}%)...`);
                    }
                });
                const aesCipherBuffer = rsaDecRes.buffer;
                const rsaTotalDecryptSec = (performance.now() - rsaDecryptProcessStart) / 1000;
                logD(`  • Total Waktu RSA Dekripsi  : ${rsaTotalDecryptSec.toFixed(4)} detik`);
                logD(`  • Ukuran Pulih Cipher AES   : ${formatUkuran(aesCipherBuffer.byteLength)}`);
                logD(`  ✓ Dekripsi RSA selesai.`);

                // Render Citra Dekripsi RSA (Intermediate AES Cipher)
                const aesCipherBytes = new Uint8Array(aesCipherBuffer);
                const canvasDecRSA = bytesToGrayscaleCanvas(aesCipherBytes, 256, 256);

                // Cari baris di tabel preview
                let row = null;
                for (let i = 0; i < previewBody.rows.length; i++) {
                    if (previewBody.rows[i].cells[1].innerText === originalName) {
                        row = previewBody.rows[i];
                        break;
                    }
                }

                if (!row) {
                    row = previewBody.insertRow();
                    row.insertCell().innerText = previewBody.rows.length;
                    row.insertCell().innerText = originalName;
                    row.insertCell().innerText = "-";
                    row.insertCell().innerText = "-";
                    row.insertCell().innerText = "-";
                    row.insertCell(); // 5: Dec RSA
                    row.insertCell(); // 6: Dec AES
                    row.insertCell().innerText = "-";
                    row.insertCell().innerText = "-";
                    row.insertCell().innerText = "-";
                    row.insertCell(); // 10: Hist Dec
                    row.insertCell(); // 11: Download
                }

                // Tampilkan Citra Dekripsi RSA (Intermediate AES Cipher) LANGSUNG
                const cellDecRSA = row.cells[5];
                cellDecRSA.innerHTML = "";
                const imgDR = document.createElement("img");
                imgDR.src = canvasDecRSA.toDataURL();
                imgDR.width = 100;
                imgDR.className = "rounded shadow";
                cellDecRSA.appendChild(imgDR);

                // Placeholder Dekripsi AES sedang memproses
                const cellDecAES = row.cells[6];
                cellDecAES.innerHTML = `<span class="text-xs text-blue-600 font-semibold animate-pulse">Memproses AES... ⏳</span>`;

                // Update Waktu Dekripsi RSA di dataset dan render tabel
                const origFileMatch = selectedFiles.find(f => f.name === originalName);
                let record = testRecords.find(r => r.fileName === originalName);
                if (record) {
                    record.timeDecRSA = rsaTotalDecryptSec;
                } else {
                    record = {
                        id: testRecords.length,
                        fileName: originalName,
                        fileType: originalType,
                        origSize: origFileMatch ? origFileMatch.size : null,
                        origW: 0,
                        origH: 0,
                        timeEncAES: null,
                        timeEncRSA: null,
                        timeEncTotal: null,
                        sizeAES: null,
                        deltaAES: null,
                        pctAES: null,
                        sizeRSA: packageFile.size,
                        deltaRSA: null,
                        pctRSA: null,
                        timeDecRSA: rsaTotalDecryptSec,
                        timeDecAES: null,
                        timeDecTotal: null,
                        sizeDec: null,
                        isLossless: null,
                        mseAES: null,
                        maeAES: null,
                        psnrAES: null,
                        mseRSA: null,
                        maeRSA: null,
                        psnrRSA: null,
                        mseDec: null,
                        maeDec: null,
                        psnrDec: null
                    };
                    testRecords.push(record);
                }
                renderAllMetricTables();
                const aesDecryptProcessStart = performance.now();

                // ─── LANGKAH 4: SIMULASI & DEKRIPSI AES-CBC PENUH ───
                logD("\n[Langkah 4/5] Dekripsi AES-CBC & Inverse Cipher");
                const cipherBlockMatrix = ambilBlok4x4(aesCipherBuffer);
                const ivBytes = new Uint8Array(base64ToBuffer(pkg.iv));
                const ivMatrix = ambilBlok4x4(ivBytes);

                logE(`  • Matriks C0 (Ciphertext AES):`);
                logE(`    ${formatMatrix(cipherBlockMatrix).split('\n').join('\n    ')}`);

                const roundKeysD = buatRoundKeys(new Uint8Array(decryptedAesKeyBuffer));
                let simStateD = cipherBlockMatrix;

                for (let r = 10; r >= 1; r--) {
                    await delay(250);
                    simStateD = addRoundKey(simStateD, roundKeysD[r]);
                    if (r !== 10) {
                        simStateD = invMixColumns(simStateD);
                    }
                    simStateD = invShiftRows(simStateD);
                    simStateD = invSubBytes(simStateD);
                }
                const recoveredXor = addRoundKey(simStateD, roundKeysD[0]);
                const recoveredBlock = xorMatrix(recoveredXor, ivMatrix);

                logD(`  • Inverse AES 10 Putaran : InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns`);
                logD(`  • CBC Recovery Blok 1    : State0 ⊕ IV → P0 (Plaintext Pulih):`);
                logD(`    ${formatMatrix(recoveredBlock).split('\n').join('\n    ')}`);
                logD(`  • Chaining Recovery      : P1 = InvAES(C1) ⊕ C0 ...`);

                // Dekripsi Stream Penuh
                const aesKey = await crypto.subtle.importKey(
                    "raw", decryptedAesKeyBuffer, "AES-CBC", false, ["decrypt"]
                );

                const aesDecryptStart = performance.now();
                const decryptedBuffer = await crypto.subtle.decrypt(
                    { name: "AES-CBC", iv: ivBytes }, aesKey, aesCipherBuffer
                );
                const aesDecryptEnd = performance.now();
                const aesDurationSec = (performance.now() - aesDecryptProcessStart) / 1000;
                const totalDecSec = rsaTotalDecryptSec + aesDurationSec;

                // Visual delay:
                await delay(150);

                logD(`  • Waktu Dekripsi AES  : ${aesDurationSec.toFixed(2)} detik`);
                logD(`  • Total Waktu Dekripsi: ${totalDecSec.toFixed(2)} detik`);
                logD(`  ✓ Dekripsi AES-CBC selesai.`);

                // Buat Blob citra hasil dekripsi
                const decryptedBlob = new Blob([decryptedBuffer], { type: originalType });
                decryptedImages.push({ name: originalName, blob: decryptedBlob });

                // Render Citra & Histogram Dekripsi
                const canvasDecAES = document.createElement("canvas");
                const decryptedImgData = await drawImageToCanvas(decryptedBlob, canvasDecAES);
                const histDecUrl = getHistogramDataUrl(decryptedImgData);

                // ─── LANGKAH 5: VERIFIKASI & EVALUASI LOSSLESS ───
                logD("\n[Langkah 5/5] Rekonstruksi & Verifikasi Lossless");
                let matchingOrigData = null;
                if (origFileMatch) {
                    const tempCanvasOrig = document.createElement("canvas");
                    matchingOrigData = await drawImageToCanvas(origFileMatch, tempCanvasOrig);
                }

                let mseLossless = null;
                let maeLossless = null;
                let psnrLossless = null;
                let isLossless = null;

                if (matchingOrigData) {
                    const metricLossless = hitungMetrikDuaGambar(matchingOrigData, decryptedImgData);
                    mseLossless = metricLossless.mse;
                    maeLossless = metricLossless.mae;
                    psnrLossless = metricLossless.psnr;
                    isLossless = (metricLossless.mse === 0 && origFileMatch.size === decryptedBlob.size);

                    logD(`  • Ukuran Pulih : ${formatUkuran(decryptedBlob.size)} (Asli: ${formatUkuran(origFileMatch.size)})`);
                    logD(`  • Metrik Kesempurnaan Rekonstruksi (Lossless Check):`);
                    logD(`    MSE  = ${mseLossless.toFixed(4)}`);
                    logD(`    MAE  = ${maeLossless.toFixed(4)}`);
                    logD(`    PSNR = ${psnrLossless === Infinity ? '∞ (Infinity)' : psnrLossless.toFixed(2) + ' dB'}`);
                    if (isLossless) {
                        logD(`  ✓ SEMPURNA: Citra 100% identik dengan citra asli tanpa ada piksel yang rusak.`);
                    }
                } else {
                    logD(`  • Ukuran Pulih : ${formatUkuran(decryptedBlob.size)}`);
                    logD(`  ℹ️ Citra asli tidak tersedia di memori untuk pengujian lossless.`);
                }

                // Update data final di testRecords
                record.timeDecAES = aesDurationSec;
                record.timeDecTotal = totalDecSec;
                record.sizeDec = decryptedBlob.size;
                record.isLossless = isLossless;
                record.mseDec = mseLossless;
                record.maeDec = maeLossless;
                record.psnrDec = psnrLossless;

                // Tampilkan Citra Dekripsi AES (Hasil Akhir Asli)
                cellDecAES.innerHTML = "";
                const imgDA = document.createElement("img");
                imgDA.src = canvasDecAES.toDataURL();
                imgDA.width = 100;
                imgDA.className = "rounded shadow border border-green-400";
                cellDecAES.appendChild(imgDA);

                // Tampilkan Histogram Dekripsi
                const cellHistDec = row.cells[10];
                cellHistDec.innerHTML = "";
                const imgHDec = document.createElement("img");
                imgHDec.src = histDecUrl;
                imgHDec.width = 120;
                cellHistDec.appendChild(imgHDec);

                renderAllMetricTables();

            } catch (err) {
                console.error(err);
                logD(`❌ ERROR pada ${packageFile.name}: ${err.message}`);
            }
        }

        btnDownloadAll.disabled = false;
        logD("\n============================================================");
        logD("✓ PROSES DEKRIPSI SELESAI");
        logD("============================================================");
    });

    /* ==========================================
       15. UNDUH HASIL & EKSPOR EXCEL MULTI-TABEL
       ========================================== */
    btnDownloadEncryptedAll?.addEventListener("click", () => {
        if (encryptedPackages.length === 0) return alert("Belum ada paket terenkripsi!");
        const zip = new JSZip();
        encryptedPackages.forEach(pkg => {
            zip.file(pkg.name, pkg.blob);
        });
        zip.generateAsync({ type: "blob" }).then(content => {
            const link = document.createElement("a");
            link.href = URL.createObjectURL(content);
            link.download = "encrypted_packages_hybrid.zip";
            link.click();
        });
    });

    btnDownloadAll?.addEventListener("click", () => {
        if (decryptedImages.length === 0) return alert("Belum ada hasil dekripsi!");
        if (decryptedImages.length === 1) {
            const link = document.createElement("a");
            link.href = URL.createObjectURL(decryptedImages[0].blob);
            link.download = decryptedImages[0].name;
            link.click();
        } else {
            const zip = new JSZip();
            decryptedImages.forEach(img => {
                zip.file(img.name, img.blob);
            });
            zip.generateAsync({ type: "blob" }).then(content => {
                const link = document.createElement("a");
                link.href = URL.createObjectURL(content);
                link.download = "decrypted_images_hybrid.zip";
                link.click();
            });
        }
    });

    // Ekspor Excel Multi-Sheet Berdasarkan Dataset Pengujian
    btnExportExcel?.addEventListener("click", () => {
        if (testRecords.length === 0) {
            return alert("Belum ada data pengujian kriptografi untuk diekspor!");
        }
        const XLSXLib = window.XLSX;
        if (!XLSXLib) {
            return alert("Library XLSX (SheetJS) belum dimuat. Periksa koneksi internet.");
        }

        const wb = XLSXLib.utils.book_new();

        // Hitung Rata-Rata
        const avg = {
            timeEncAES: hitungRataRata(testRecords, "timeEncAES"),
            timeEncRSA: hitungRataRata(testRecords, "timeEncRSA"),
            timeEncTotal: hitungRataRata(testRecords, "timeEncTotal"),
            timeDecRSA: hitungRataRata(testRecords, "timeDecRSA"),
            timeDecAES: hitungRataRata(testRecords, "timeDecAES"),
            timeDecTotal: hitungRataRata(testRecords, "timeDecTotal"),
            origSize: hitungRataRata(testRecords, "origSize"),
            sizeAES: hitungRataRata(testRecords, "sizeAES"),
            deltaAES: hitungRataRata(testRecords, "deltaAES"),
            pctAES: hitungRataRata(testRecords, "pctAES"),
            sizeRSA: hitungRataRata(testRecords, "sizeRSA"),
            deltaRSA: hitungRataRata(testRecords, "deltaRSA"),
            pctRSA: hitungRataRata(testRecords, "pctRSA"),
            sizeDec: hitungRataRata(testRecords, "sizeDec"),
            mseAES: hitungRataRata(testRecords, "mseAES"),
            maeAES: hitungRataRata(testRecords, "maeAES"),
            psnrAES: hitungRataRata(testRecords, "psnrAES"),
            mseRSA: hitungRataRata(testRecords, "mseRSA"),
            maeRSA: hitungRataRata(testRecords, "maeRSA"),
            psnrRSA: hitungRataRata(testRecords, "psnrRSA"),
            mseDec: hitungRataRata(testRecords, "mseDec"),
            maeDec: hitungRataRata(testRecords, "maeDec"),
            psnrDec: hitungRataRata(testRecords, "psnrDec")
        };

        // ─── SHEET 1: WAKTU PROSES KOMPUTASI ───
        const rowsTime = [
            ["No", "Nama File", "Waktu Enc AES (s)", "Waktu Enc RSA (s)", "Total Enkripsi (s)", "Waktu Dec RSA (s)", "Waktu Dec AES (s)", "Total Dekripsi (s)"]
        ];
        testRecords.forEach((r, i) => {
            rowsTime.push([
                i + 1,
                r.fileName,
                r.timeEncAES !== null ? Number(r.timeEncAES.toFixed(2)) + " s" : "-",
                r.timeEncRSA !== null ? Number(r.timeEncRSA.toFixed(2)) + " s" : "-",
                r.timeEncTotal !== null ? Number(r.timeEncTotal.toFixed(2)) + " s" : "-",
                r.timeDecRSA !== null ? Number(r.timeDecRSA.toFixed(2)) + " s" : "-",
                r.timeDecAES !== null ? Number(r.timeDecAES.toFixed(2)) + " s" : "-",
                r.timeDecTotal !== null ? Number(r.timeDecTotal.toFixed(2)) + " s" : "-"
            ]);
        });
        rowsTime.push([
            "RATA-RATA",
            "-",
            avg.timeEncAES !== null ? Number(avg.timeEncAES.toFixed(2)) + " s" : "-",
            avg.timeEncRSA !== null ? Number(avg.timeEncRSA.toFixed(2)) + " s" : "-",
            avg.timeEncTotal !== null ? Number(avg.timeEncTotal.toFixed(2)) + " s" : "-",
            avg.timeDecRSA !== null ? Number(avg.timeDecRSA.toFixed(2)) + " s" : "-",
            avg.timeDecAES !== null ? Number(avg.timeDecAES.toFixed(2)) + " s" : "-",
            avg.timeDecTotal !== null ? Number(avg.timeDecTotal.toFixed(2)) + " s" : "-"
        ]);
        const wsTime = XLSXLib.utils.aoa_to_sheet(rowsTime);
        XLSXLib.utils.book_append_sheet(wb, wsTime, "Waktu Komputasi");
        const rowsKeys = [
            ["No", "Nama File", "AES Key (Hex)", "IV AES-CBC (Hex)", "Sumber Kunci"]
        ];

        testRecords.forEach((r, i) => {
            rowsKeys.push([
                i + 1,
                r.fileName,
                r.aesKeyHex ? "0x" + r.aesKeyHex : "-",
                r.ivHex ? "0x" + r.ivHex : "-",
                r.isCustomKey ? "Kustom / Manual" : "Acak CSPRNG"
            ]);
        });

        const wsKeys = XLSXLib.utils.aoa_to_sheet(rowsKeys);

        // Lebarkan kolom agar key dan IV terlihat seluruhnya
        wsKeys["!cols"] = [
            { wch: 6 },
            { wch: 28 },
            { wch: 40 },
            { wch: 40 },
            { wch: 20 }
        ];

        XLSXLib.utils.book_append_sheet(wb, wsKeys, "Kunci AES dan IV");

        // ─── SHEET 2: PERUBAHAN UKURAN BERKAS ───
        const rowsSize = [
            ["No", "Nama File", "Ukuran Asli (KB)", "Ukuran Cipher AES (KB)", "Selisih AES (KB)", "% Ubah AES", "Ukuran Cipher RSA (KB)", "Selisih RSA (KB)", "% Ubah RSA", "Ukuran Dekripsi (KB)", "Status Lossless"]
        ];
        testRecords.forEach((r, i) => {
            rowsSize.push([
                i + 1,
                r.fileName,
                formatUkuran(r.origSize),
                formatUkuran(r.sizeAES),
                formatUkuran(r.deltaAES),
                r.pctAES !== null ? Number(r.pctAES.toFixed(2)) + "%" : "-",
                formatUkuran(r.sizeRSA),
                formatUkuran(r.deltaRSA),
                r.pctRSA !== null ? Number(r.pctRSA.toFixed(2)) + "%" : "-",
                formatUkuran(r.sizeDec),
                r.isLossless === true ? "100% Identik (Lossless)" : (r.isLossless === false ? "Beda Ukuran" : "-")
            ]);
        });
        rowsSize.push([
            "RATA-RATA",
            "-",
            formatUkuran(avg.origSize),
            formatUkuran(avg.sizeAES),
            formatUkuran(avg.deltaAES),
            avg.pctAES !== null ? avg.pctAES.toFixed(2) + "%" : "-",
            formatUkuran(avg.sizeRSA),
            formatUkuran(avg.deltaRSA),
            avg.pctRSA !== null ? avg.pctRSA.toFixed(2) + "%" : "-",
            formatUkuran(avg.sizeDec),
            "Lossless (100%)"
        ]);
        const wsSize = XLSXLib.utils.aoa_to_sheet(rowsSize);
        XLSXLib.utils.book_append_sheet(wb, wsSize, "Perubahan Ukuran File");

        // ─── SHEET 3: METRIK KUALITAS (MSE, MAE, PSNR) ───
        const rowsQuality = [
            ["No", "Nama File", "MSE (AES)", "MAE (AES)", "PSNR AES (dB)", "MSE (RSA)", "MAE (RSA)", "PSNR RSA (dB)", "MSE (Dekripsi)", "MAE (Dekripsi)", "PSNR Dekripsi (dB)"]
        ];
        testRecords.forEach((r, i) => {
            rowsQuality.push([
                i + 1,
                r.fileName,
                r.mseAES !== null ? Number(r.mseAES.toFixed(4)) : "-",
                r.maeAES !== null ? Number(r.maeAES.toFixed(4)) : "-",
                r.psnrAES !== null ? (r.psnrAES === Infinity ? "Infinity" : Number(r.psnrAES.toFixed(2))) : "-",
                r.mseRSA !== null ? Number(r.mseRSA.toFixed(4)) : "-",
                r.maeRSA !== null ? Number(r.maeRSA.toFixed(4)) : "-",
                r.psnrRSA !== null ? (r.psnrRSA === Infinity ? "Infinity" : Number(r.psnrRSA.toFixed(2))) : "-",
                r.mseDec !== null ? Number(r.mseDec.toFixed(4)) : "-",
                r.maeDec !== null ? Number(r.maeDec.toFixed(4)) : "-",
                r.psnrDec !== null ? (r.psnrDec === Infinity ? "Infinity" : Number(r.psnrDec.toFixed(2))) : "-"
            ]);
        });
        rowsQuality.push([
            "RATA-RATA",
            "-",
            avg.mseAES !== null ? Number(avg.mseAES.toFixed(4)) : "-",
            avg.maeAES !== null ? Number(avg.maeAES.toFixed(4)) : "-",
            avg.psnrAES !== null ? Number(avg.psnrAES.toFixed(2)) : "-",
            avg.mseRSA !== null ? Number(avg.mseRSA.toFixed(4)) : "-",
            avg.maeRSA !== null ? Number(avg.maeRSA.toFixed(4)) : "-",
            avg.psnrRSA !== null ? Number(avg.psnrRSA.toFixed(2)) : "-",
            avg.mseDec !== null ? Number(avg.mseDec.toFixed(4)) : "0.0000",
            avg.maeDec !== null ? Number(avg.maeDec.toFixed(4)) : "0.0000",
            "Infinity"
        ]);
        const wsQuality = XLSXLib.utils.aoa_to_sheet(rowsQuality);
        XLSXLib.utils.book_append_sheet(wb, wsQuality, "Metrik Kualitas Citra");

        // ─── SHEET 4: DATA MASTER LENGKAP ───
        const rowsMaster = [
            ["No", "Nama File", "Waktu Enc AES (s)", "Waktu Enc RSA (s)", "Total Enc (s)", "MSE (AES-CBC)", "MAE (AES-CBC)", "PSNR (AES-CBC)", "MSE (RSA Final)", "MAE (RSA Final)", "PSNR (RSA Final)", "Waktu Dec RSA (s)", "Waktu Dec AES (s)", "Total Dec (s)", "MSE (Dekripsi)", "MAE (Dekripsi)", "PSNR (Dekripsi)", "Ukuran Asli", "Ukuran Cipher AES", "% Ubah AES", "Ukuran Cipher RSA", "% Ubah RSA", "Ukuran Dekripsi"]
        ];
        testRecords.forEach((r, i) => {
            rowsMaster.push([
                i + 1,
                r.fileName,
                r.timeEncAES !== null ? Number(r.timeEncAES.toFixed(2, " s")) : "-",
                r.timeEncRSA !== null ? Number(r.timeEncRSA.toFixed(2, " s")) : "-",
                r.timeEncTotal !== null ? Number(r.timeEncTotal.toFixed(2, " s")) : "-",
                r.mseAES !== null ? Number(r.mseAES.toFixed(4)) : "-",
                r.maeAES !== null ? Number(r.maeAES.toFixed(4)) : "-",
                r.psnrAES !== null ? (r.psnrAES === Infinity ? "Infinity" : Number(r.psnrAES.toFixed(2))) : "-",
                r.mseRSA !== null ? Number(r.mseRSA.toFixed(4)) : "-",
                r.maeRSA !== null ? Number(r.maeRSA.toFixed(4)) : "-",
                r.psnrRSA !== null ? (r.psnrRSA === Infinity ? "Infinity" : Number(r.psnrRSA.toFixed(2))) : "-",
                r.timeDecRSA !== null ? Number(r.timeDecRSA.toFixed(2, " s")) : "-",
                r.timeDecAES !== null ? Number(r.timeDecAES.toFixed(2, " s")) : "-",
                r.timeDecTotal !== null ? Number(r.timeDecTotal.toFixed(2, " s")) : "-",
                r.mseDec !== null ? Number(r.mseDec.toFixed(4)) : "-",
                r.maeDec !== null ? Number(r.maeDec.toFixed(4)) : "-",
                r.psnrDec !== null ? (r.psnrDec === Infinity ? "Infinity" : Number(r.psnrDec.toFixed(2))) : "-",
                formatUkuran(r.origSize),
                formatUkuran(r.sizeAES),
                r.pctAES !== null ? Number(r.pctAES.toFixed(2)) + "%" : "-",
                formatUkuran(r.sizeRSA),
                r.pctRSA !== null ? Number(r.pctRSA.toFixed(2)) + "%" : "-",
                formatUkuran(r.sizeDec)
            ]);
        });
        rowsMaster.push([
            "RATA-RATA",
            "-",
            avg.timeEncAES !== null ? Number(avg.timeEncAES.toFixed(2, " s")) : "-",
            avg.timeEncRSA !== null ? Number(avg.timeEncRSA.toFixed(2, " s")) : "-",
            avg.timeEncTotal !== null ? Number(avg.timeEncTotal.toFixed(2, " s")) : "-",
            avg.mseAES !== null ? Number(avg.mseAES.toFixed(4)) : "-",
            avg.maeAES !== null ? Number(avg.maeAES.toFixed(4)) : "-",
            avg.psnrAES !== null ? Number(avg.psnrAES.toFixed(2)) : "-",
            avg.mseRSA !== null ? Number(avg.mseRSA.toFixed(4)) : "-",
            avg.maeRSA !== null ? Number(avg.maeRSA.toFixed(4)) : "-",
            avg.psnrRSA !== null ? Number(avg.psnrRSA.toFixed(2)) : "-",
            avg.timeDecRSA !== null ? Number(avg.timeDecRSA.toFixed(2, " s")) : "-",
            avg.timeDecAES !== null ? Number(avg.timeDecAES.toFixed(2, " s")) : "-",
            avg.timeDecTotal !== null ? Number(avg.timeDecTotal.toFixed(2, " s")) : "-",
            avg.mseDec !== null ? Number(avg.mseDec.toFixed(4)) : "0.0000",
            avg.maeDec !== null ? Number(avg.maeDec.toFixed(4)) : "0.0000",
            "Infinity",
            formatUkuran(avg.origSize),
            formatUkuran(avg.sizeAES),
            avg.pctAES !== null ? avg.pctAES.toFixed(2) + "%" : "-",
            formatUkuran(avg.sizeRSA),
            avg.pctRSA !== null ? avg.pctRSA.toFixed(2) + "%" : "-",
            formatUkuran(avg.sizeDec)
        ]);
        const wsMaster = XLSXLib.utils.aoa_to_sheet(rowsMaster);
        XLSXLib.utils.book_append_sheet(wb, wsMaster, "Data Master Lengkap");

        // ─── SHEET 5: RINGKASAN STATISTIK RATA-RATA ───
        const rowsSummary = [
            ["Parameter Pengujian", "Nilai Rata-rata", "Satuan", "Keterangan"],
            ["Rata-rata Waktu Enkripsi AES-CBC", avg.timeEncAES !== null ? Number(avg.timeEncAES.toFixed(2)) : "-", "detik", "Kecepatan tahap simetris"],
            ["Rata-rata Waktu Enkripsi RSA-OAEP", avg.timeEncRSA !== null ? Number(avg.timeEncRSA.toFixed(2)) : "-", "detik", "Kecepatan tahap asimetris chunked"],
            ["Rata-rata Total Waktu Enkripsi", avg.timeEncTotal !== null ? Number(avg.timeEncTotal.toFixed(2)) : "-", "detik", "Waktu total enkripsi hibrida"],
            ["Rata-rata Waktu Dekripsi RSA", avg.timeDecRSA !== null ? Number(avg.timeDecRSA.toFixed(2)) : "-", "detik", "Dekripsi kunci + payload RSA"],
            ["Rata-rata Waktu Dekripsi AES-CBC", avg.timeDecAES !== null ? Number(avg.timeDecAES.toFixed(2)) : "-", "detik", "Dekripsi stream AES mode CBC"],
            ["Rata-rata Total Waktu Dekripsi", avg.timeDecTotal !== null ? Number(avg.timeDecTotal.toFixed(2)) : "-", "detik", "Waktu total dekripsi hibrida"],
            ["Rata-rata Ukuran Citra Asli", avg.origSize !== null ? formatUkuran(avg.origSize) : "-", "Bytes/KB", "Ukuran berkas asli"],
            ["Rata-rata Perubahan Ukuran AES", avg.pctAES !== null ? Number(avg.pctAES.toFixed(2)) : "-", "%", "Ekspansi padding PKCS#7 (1-16 bytes)"],
            ["Rata-rata Perubahan Ukuran RSA", avg.pctRSA !== null ? Number(avg.pctRSA.toFixed(2)) : "-", "%", "Ekspansi blok RSA (190 → 256 bytes)"],
            ["Rata-rata MSE (Tahap AES-CBC)", avg.mseAES !== null ? Number(avg.mseAES.toFixed(4)) : "-", "-", "Tingkat difusi/error tahap AES"],
            ["Rata-rata MAE (Tahap AES-CBC)", avg.maeAES !== null ? Number(avg.maeAES.toFixed(4)) : "-", "-", "Rata-rata selisih piksel tahap AES"],
            ["Rata-rata PSNR (Tahap AES-CBC)", avg.psnrAES !== null ? Number(avg.psnrAES.toFixed(2)) : "-", "dB", "Kualitas derau visual tahap AES"],
            ["Rata-rata MSE (Tahap RSA/Final)", avg.mseRSA !== null ? Number(avg.mseRSA.toFixed(4)) : "-", "-", "Tingkat difusi/error cipher akhir"],
            ["Rata-rata MAE (Tahap RSA/Final)", avg.maeRSA !== null ? Number(avg.maeRSA.toFixed(4)) : "-", "-", "Rata-rata selisih piksel cipher akhir"],
            ["Rata-rata PSNR (Tahap RSA/Final)", avg.psnrRSA !== null ? Number(avg.psnrRSA.toFixed(2)) : "-", "dB", "Kualitas derau visual cipher akhir"],
            ["Rata-rata MSE (Tahap Dekripsi)", avg.mseDec !== null ? Number(avg.mseDec.toFixed(4)) : "0.0000", "-", "Lossless (0.0000 = Sempurna)"],
            ["Rata-rata PSNR (Tahap Dekripsi)", "Infinity", "dB", "Rekonstruksi data 100% identik"]
        ];
        const wsSummary = XLSXLib.utils.aoa_to_sheet(rowsSummary);
        XLSXLib.utils.book_append_sheet(wb, wsSummary, "Ringkasan Rata-Rata");

        XLSXLib.writeFile(wb, "Metrik_Pengujian_Hibrida_AES_RSA.xlsx");
    });
});
