'use strict';

/**
 * Weavy API forwarder — Netlify Function (tanpa dependensi, Node 18+).
 *
 * Jalur: app (VPS) --POST--> fungsi ini --HTTPS--> https://api.weavy.ai
 * Fungsi ini HANYA meneruskan request; ia tidak menyimpan apa pun dan tidak
 * pernah memanggil Weavy atas inisiatif sendiri.
 *
 * Kontrak request (JSON body):
 *   { secret, method, path, idToken, body }
 *     secret  : harus sama dengan env WEAVY_PROXY_SECRET (wajib).
 *     method  : GET | POST | PUT | DELETE | PATCH.
 *     path    : HARUS diawali "/api/v1/", boleh bawa query string
 *               (mis. "/api/v1/model-runs/status?predictionIds=<id>").
 *     idToken : Firebase idToken (opsional). Bila kosong/tidak ada, request
 *               diteruskan TANPA header Authorization — supaya endpoint
 *               publik seperti /api/v1/maintenance/status bisa dites
 *               tanpa akun.
 *     body    : JSON body untuk upstream (opsional, hanya untuk method
 *               yang membawa body).
 *
 * Kontrak respons (selalu HTTP 200 bila request lolos validasi):
 *   { status, data }
 *     status : status HTTP upstream apa adanya (termasuk non-2xx — error
 *              upstream TIDAK diubah jadi 500 supaya client melihat
 *              error asli Weavy).
 *     data   : JSON upstream bila bisa di-parse; bila upstream menjawab
 *              teks non-JSON, { raw: "<teks>" }.
 *
 * Validasi yang gagal menjawab langsung (bukan via upstream):
 *   401 { error: "unauthorized" }  — secret salah / tidak ada.
 *   400 { error: "bad_request" }   — JSON tidak valid, method tidak
 *                                    diizinkan, atau path tidak valid.
 *   413 { error: "payload_too_large" } — body > 1 MB.
 *   502 { error: "upstream_timeout" | "upstream_error" } — upstream
 *                                    tidak menjawab / gagal dijangkau.
 *
 * ATURAN LOG (PENTING — jangan dilanggar):
 *   JANGAN PERNAH log secret, idToken, body, atau query string.
 *   Satu-satunya yang boleh masuk log adalah method + pathname TANPA
 *   query (lihat satu-satunya console.log di bawah). Alasannya:
 *   log Netlify tersimpan di sisi provider dan bisa dibaca siapa pun
 *   yang punya akses dashboard — satu baris log yang bocor sama dengan
 *   membocorkan kredensial akun pool. Query string dilarang karena
 *   bisa berisi predictionId / data sensitif lain.
 *
 * Batas yang disengaja:
 *   - Body > 1 MB ditolak (413). Forwarder ini hanya untuk JSON API.
 *     File binary TIDAK PERNAH dikirim lewat sini — upload file lewat
 *     upload-by-URL (staging publik + /api/v1/assets/upload?file=<URL>).
 *   - Timeout upstream 25 detik (di bawah batas fungsi Netlify 26 dtk
 *     di paket Pro; paket gratis 10 dtk — lihat README).
 *   - Base URL upstream bisa di-override env WEAVY_API_BASE (default
 *     https://api.weavy.ai). Seam ini HANYA untuk pengujian mock lokal;
 *     di produksi env tersebut tidak diset.
 */

const crypto = require('node:crypto');

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB
const UPSTREAM_TIMEOUT_MS = 25_000;
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH']);
const DEFAULT_BASE = 'https://api.weavy.ai';

/** Bandingkan dua string dengan timing-safe compare. Salah satu tidak ada -> false. */
function secretsEqual(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string' || expected.length === 0) {
    return false;
  }
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) {
    // Tetap lakukan compare dummy supaya waktu respons tidak membocorkan panjang.
    const dummy = Buffer.alloc(Math.max(a.length, b.length));
    crypto.timingSafeEqual(dummy, dummy);
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

function jsonResponse(statusCode, payload) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  };
}

exports.handler = async (event) => {
  // Hanya POST yang dilayani; Netlify event.httpMethod adalah method ke fungsi ini,
  // BUKAN method upstream (yang ada di dalam JSON body).
  if (event.httpMethod && event.httpMethod !== 'POST') {
    return jsonResponse(405, { error: 'method_not_allowed' });
  }

  // Batas ukuran dihitung dari RAW request body (sebelum parse) — satu-satunya
  // pengukuran yang tidak bisa diakali dengan body JSON yang "kecil" di luar.
  const rawBody = typeof event.body === 'string' ? event.body : JSON.stringify(event.body ?? '');
  if (Buffer.byteLength(rawBody, 'utf8') > MAX_BODY_BYTES) {
    return jsonResponse(413, { error: 'payload_too_large' });
  }

  let payload;
  try {
    payload = JSON.parse(rawBody || '{}');
  } catch {
    return jsonResponse(400, { error: 'bad_request', detail: 'invalid_json' });
  }

  // (a) Secret — dicek dulu, sebelum validasi lain, supaya tidak ada info
  //     tentang bentuk request yang bocor ke pemanggil tanpa secret.
  //     Pesan error sengaja generik: tidak dijelaskan secret-nya salah,
  //     tidak ada, atau env-nya belum diset.
  if (!secretsEqual(payload.secret, process.env.WEAVY_PROXY_SECRET)) {
    return jsonResponse(401, { error: 'unauthorized' });
  }

  // (b) Path — harus path relatif di bawah /api/v1/. Cek "://" dan ".."
  //     mencegah SSRF ke host lain atau traversal keluar prefix.
  //     Query string dipisah dulu: yang divalidasi adalah pathname-nya.
  const path = payload.path;
  if (typeof path !== 'string' || path.length === 0) {
    return jsonResponse(400, { error: 'bad_request', detail: 'invalid_path' });
  }
  const pathname = path.split('?')[0];
  if (!pathname.startsWith('/api/v1/') || path.includes('://') || pathname.includes('..')) {
    return jsonResponse(400, { error: 'bad_request', detail: 'invalid_path' });
  }

  // (c) Method upstream hanya yang diizinkan.
  const method = typeof payload.method === 'string' ? payload.method.toUpperCase() : '';
  if (!ALLOWED_METHODS.has(method)) {
    return jsonResponse(400, { error: 'bad_request', detail: 'invalid_method' });
  }

  // (d) Batas ukuran body JSON yang diteruskan (lapis kedua; lapis pertama
  //     di atas sudah menolak raw request > 1 MB).
  let upstreamBody;
  if (payload.body !== undefined && payload.body !== null) {
    upstreamBody = JSON.stringify(payload.body);
    if (Buffer.byteLength(upstreamBody, 'utf8') > MAX_BODY_BYTES) {
      return jsonResponse(413, { error: 'payload_too_large' });
    }
  }

  // LOG: hanya method + pathname TANPA query string.
  // JANGAN tambahkan secret / idToken / body / query string ke log ini.
  console.log(`weavy-proxy ${method} ${pathname}`);

  const base = (process.env.WEAVY_API_BASE || DEFAULT_BASE).replace(/\/+$/, '');
  const headers = { Accept: 'application/json' };
  if (upstreamBody !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  // idToken kosong -> forward TANPA header Authorization (endpoint publik).
  if (typeof payload.idToken === 'string' && payload.idToken.length > 0) {
    headers.Authorization = `Bearer ${payload.idToken}`;
  }

  let upstream;
  try {
    upstream = await fetch(`${base}${path}`, {
      method,
      headers,
      body: method === 'GET' ? undefined : upstreamBody,
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch (err) {
    if (err && err.name === 'TimeoutError') {
      return jsonResponse(502, { error: 'upstream_timeout' });
    }
    return jsonResponse(502, { error: 'upstream_error' });
  }

  const text = await upstream.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }

  // Error upstream (4xx/5xx) TETAP diteruskan apa adanya di dalam envelope
  // {status, data} — jangan diubah jadi 500.
  return jsonResponse(200, { status: upstream.status, data });
};
