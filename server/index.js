// 여행 앱 장소별 메모 동기화 서버 (Railway)
// - 메모 본문은 앱에서 암호화된 상태로만 받음 (서버는 내용을 알 수 없음)
// - 인증: 앱 비밀번호에서 만든 토큰의 SHA-256 값을 MEMO_TOKEN_SHA256 환경 변수로 확인
// 환경 변수: DATABASE_URL(Railway Postgres), MEMO_TOKEN_SHA256, ALLOWED_ORIGIN(기본 https://hyunjuu-lee.github.io)
'use strict';
const http = require('http');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = +process.env.PORT || 3000;
const ORIGIN = process.env.ALLOWED_ORIGIN || 'https://hyunjuu-lee.github.io';
const TOKEN_HASH = (process.env.MEMO_TOKEN_SHA256 || '').trim().toLowerCase();
if (!/^[0-9a-f]{64}$/.test(TOKEN_HASH)) {
  console.error('MEMO_TOKEN_SHA256 환경 변수가 없거나 형식이 올바르지 않습니다 (64자리 16진수).');
  process.exit(1);
}
if (!process.env.DATABASE_URL) {
  console.error('DATABASE_URL 환경 변수가 없습니다. Railway에서 Postgres를 추가하고 연결하세요.');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: /sslmode=require/.test(process.env.DATABASE_URL) ? { rejectUnauthorized: false } : undefined
});

const ID_RE = /^[0-9a-f]{64}$/;
const MAX_BODY = 64 * 1024;
const MAX_VALUE = 24 * 1024;

function authorized(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  if (!m) return false;
  const got = crypto.createHash('sha256').update(m[1]).digest();
  return crypto.timingSafeEqual(got, Buffer.from(TOKEN_HASH, 'hex'));
}

function send(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(obj === undefined ? '' : JSON.stringify(obj));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > MAX_BODY) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

async function handle(req, res) {
  res.setHeader('Access-Control-Allow-Origin', ORIGIN);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'GET, PUT, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  res.setHeader('Access-Control-Max-Age', '600');
  if (req.method === 'OPTIONS') return send(res, 204);

  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/health') return send(res, 200, { ok: true });
  if (!authorized(req)) return send(res, 401, { error: 'unauthorized' });

  // 전체 메모 (삭제 표시 포함): { id: { v, t, d } }
  if (req.method === 'GET' && url.pathname === '/memos') {
    const r = await pool.query('SELECT id, v, t, d FROM memos');
    const out = {};
    for (const row of r.rows) out[row.id] = { v: row.v, t: Number(row.t), d: row.d };
    return send(res, 200, out);
  }

  // 메모 저장/삭제: 더 최신(t가 큰) 값만 반영
  const m = /^\/memos\/([0-9a-f]{64})$/.exec(url.pathname);
  if (req.method === 'PUT' && m && ID_RE.test(m[1])) {
    let body;
    try { body = await readJson(req); } catch (e) { return send(res, 400, { error: 'bad body' }); }
    const t = Number(body.t), d = !!body.d, v = d ? '' : String(body.v || '');
    if (!Number.isFinite(t) || t <= 0 || v.length > MAX_VALUE || (!d && !v)) return send(res, 400, { error: 'bad memo' });
    const r = await pool.query(
      `INSERT INTO memos (id, v, t, d) VALUES ($1, $2, $3, $4)
       ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v, t = EXCLUDED.t, d = EXCLUDED.d WHERE memos.t < EXCLUDED.t
       RETURNING t`, [m[1], v, t, d]);
    const cur = r.rowCount ? null : (await pool.query('SELECT v, t, d FROM memos WHERE id = $1', [m[1]])).rows[0];
    return send(res, 200, { ok: true, applied: r.rowCount > 0, current: cur ? { v: cur.v, t: Number(cur.t), d: cur.d } : undefined });
  }

  return send(res, 404, { error: 'not found' });
}

(async () => {
  await pool.query(`CREATE TABLE IF NOT EXISTS memos (
    id TEXT PRIMARY KEY, v TEXT NOT NULL, t BIGINT NOT NULL, d BOOLEAN NOT NULL DEFAULT FALSE)`);
  http.createServer((req, res) => {
    handle(req, res).catch((e) => { console.error(e); if (!res.headersSent) send(res, 500, { error: 'server error' }); else res.end(); });
  }).listen(PORT, () => console.log('memo server on :' + PORT));
})().catch((e) => { console.error('시작 실패:', e.message); process.exit(1); });
