// 여행 앱 장소별 메모 동기화 서버 (Railway)
// - 메모 본문은 앱에서 암호화된 상태로만 받음 (서버는 내용을 알 수 없음)
// - 저장: Railway Volume 안의 memos.json 파일 하나
// - 인증: 앱 비밀번호에서 만든 토큰의 SHA-256 값을 MEMO_TOKEN_SHA256 환경 변수로 확인
// 환경 변수: MEMO_TOKEN_SHA256(필수), ALLOWED_ORIGIN(기본 https://hyunjuu-lee.github.io)
//           RAILWAY_VOLUME_MOUNT_PATH(Volume을 붙이면 Railway가 자동 설정), 로컬 테스트용 MEMO_DATA_DIR
'use strict';
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = +process.env.PORT || 3000;
const ORIGIN = process.env.ALLOWED_ORIGIN || 'https://hyunjuu-lee.github.io';
const TOKEN_HASH = (process.env.MEMO_TOKEN_SHA256 || '').trim().toLowerCase();
if (!/^[0-9a-f]{64}$/.test(TOKEN_HASH)) {
  console.error('MEMO_TOKEN_SHA256 환경 변수가 없거나 형식이 올바르지 않습니다 (64자리 16진수).');
  process.exit(1);
}
const DIR = process.env.RAILWAY_VOLUME_MOUNT_PATH || process.env.MEMO_DATA_DIR;
if (!DIR) {
  console.error('저장 위치가 없습니다. Railway에서 이 서비스에 Volume을 붙여주세요 (재배포 때 메모가 사라지지 않도록).');
  process.exit(1);
}
const FILE = path.join(DIR, 'memos.json');

// ---------- 저장소: 메모리 + 파일 (쓰기는 순서대로, 임시 파일 → 교체) ----------
fs.mkdirSync(DIR, { recursive: true });
let memos = {};
try { memos = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (e) { if (e.code !== 'ENOENT') { console.error('memos.json 읽기 실패:', e.message); process.exit(1); } }
let writing = Promise.resolve();
function persist() {
  const data = JSON.stringify(memos);
  writing = writing.then(async () => {
    const tmp = FILE + '.tmp';
    await fs.promises.writeFile(tmp, data);
    await fs.promises.rename(tmp, FILE);
  });
  return writing;
}

const ID_RE = /^[0-9a-f]{64}$/;
const MAX_BODY = 64 * 1024;
const MAX_VALUE = 24 * 1024;
const MAX_MEMOS = 2000;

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
  if (req.method === 'GET' && url.pathname === '/memos') return send(res, 200, memos);

  // 메모 저장/삭제: 더 최신(t가 큰) 값만 반영
  const m = /^\/memos\/([0-9a-f]{64})$/.exec(url.pathname);
  if (req.method === 'PUT' && m && ID_RE.test(m[1])) {
    let body;
    try { body = await readJson(req); } catch (e) { return send(res, 400, { error: 'bad body' }); }
    const t = Number(body.t), d = !!body.d, v = d ? '' : String(body.v || '');
    if (!Number.isFinite(t) || t <= 0 || v.length > MAX_VALUE || (!d && !v)) return send(res, 400, { error: 'bad memo' });
    const cur = memos[m[1]];
    if (cur && cur.t >= t) return send(res, 200, { ok: true, applied: false, current: cur });
    if (!cur && Object.keys(memos).length >= MAX_MEMOS) return send(res, 507, { error: 'too many memos' });
    memos[m[1]] = { v, t, d };
    await persist();
    return send(res, 200, { ok: true, applied: true });
  }

  return send(res, 404, { error: 'not found' });
}

http.createServer((req, res) => {
  handle(req, res).catch((e) => { console.error(e); if (!res.headersSent) send(res, 500, { error: 'server error' }); else res.end(); });
}).listen(PORT, () => console.log('memo server on :' + PORT + ' · ' + FILE + ' · ' + Object.keys(memos).length + '개'));
