// 배포용: 잠긴 본문을 풀어 구글 지도 키를 넣고, 같은 비밀번호로 다시 잠가 _site/index.html로 저장
// 필요한 GitHub Secrets: SITE_PASSWORD(잠금 화면 비밀번호), GMAPS_KEY(구글 지도 API 키)
// 키가 없으면 본문을 그대로 두고 배포(지도는 대체 지도로 표시)
'use strict';
const fs = require('fs'), crypto = require('crypto'), zlib = require('zlib');

const [src, out] = process.argv.slice(2);
const PLACEHOLDER = '"__GMAPS_KEY__"';
const pw = process.env.SITE_PASSWORD || '', key = (process.env.GMAPS_KEY || '').trim();
let html = fs.readFileSync(src, 'utf8');

if (!key || !pw) {
  const miss = [!key && 'GMAPS_KEY', !pw && 'SITE_PASSWORD'].filter(Boolean).join(', ');
  console.log('::warning::Secret ' + miss + ' 을(를) 찾지 못해 구글 지도 키 없이 배포합니다. Settings > Secrets and variables > Actions의 Secrets 탭(Repository secrets)에 정확한 이름으로 있는지 확인하세요.');
  fs.writeFileSync(out, html);
  process.exit(0);
}
if (!/^[A-Za-z0-9_-]{20,}$/.test(key)) {
  console.log('::error::GMAPS_KEY 형식이 올바르지 않습니다 (AIza로 시작하는 키 전체를 넣어주세요).');
  process.exit(1);
}

const get = (re) => { const m = html.match(re); if (!m) throw new Error('암호화 블록을 찾지 못함: ' + re); return m[1]; };
const CT = Buffer.from(get(/var CT = "([^"]*)"/), 'base64');
const IV = Buffer.from(get(/IV = "([^"]*)"/), 'base64');
const SALT = Buffer.from(get(/SALT = "([^"]*)"/), 'base64');
const ITER = +get(/ITER = (\d+)/);
const aesKey = crypto.pbkdf2Sync(pw, SALT, ITER, 32, 'sha256');

let body;
try {
  const d = crypto.createDecipheriv('aes-256-gcm', aesKey, IV);
  d.setAuthTag(CT.subarray(-16));
  body = zlib.gunzipSync(Buffer.concat([d.update(CT.subarray(0, -16)), d.final()])).toString('utf8');
} catch (e) {
  console.log('::error::SITE_PASSWORD로 본문을 열지 못했습니다. 잠금 화면 비밀번호와 같은지 확인하세요.');
  process.exit(1);
}

const n = body.split(PLACEHOLDER).length - 1;
if (n !== 1) {
  console.log('::warning::본문에 키 자리표시자가 ' + n + '개 있어 키를 넣지 않고 배포합니다.');
  fs.writeFileSync(out, html);
  process.exit(0);
}
body = body.replace(PLACEHOLDER, JSON.stringify(key));

const iv = crypto.randomBytes(12);
const c = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
const ct = Buffer.concat([c.update(zlib.gzipSync(Buffer.from(body, 'utf8'), { level: 9 })), c.final(), c.getAuthTag()]);
html = html.replace(/var CT = "[^"]*"/, 'var CT = "' + ct.toString('base64') + '"')
           .replace(/IV = "[^"]*"/, 'IV = "' + iv.toString('base64') + '"');
fs.writeFileSync(out, html);
console.log('구글 지도 키를 넣어 다시 잠갔습니다.');
