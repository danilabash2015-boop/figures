const crypto = require('crypto');
const PUB = 'BDis_D1_SDH-m6y7N6qVHBr4OQ7ub6XpTaUtemHhu-S91qh4u1TXvqxOw3GSUa7NhO_WhU4fw8WsOiqM8_Gac1M';
const SITE = 'https://danilabash2015-boop.github.io';
const HOSTS = /^https:\/\/(fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com|web\.push\.apple\.com|[a-z0-9-]+\.notify\.windows\.com)\//;
const b = x => Buffer.from(x).toString('base64url');

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', SITE);
  if (req.method !== 'POST')
    return res.status(200).send(process.env.VAPID_PRIVATE ? 'Комета: сервер работает' : 'Нет ключа VAPID_PRIVATE');
  if (req.headers.origin !== SITE) return res.status(403).end();
  try {
    const { endpoint, body, ttl } = JSON.parse(req.body);
    if (!HOSTS.test(endpoint) || body.length > 4000) return res.status(400).end();
    const data = b(JSON.stringify({ typ: 'JWT', alg: 'ES256' })) + '.' +
      b(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 3600, sub: SITE }));
    const pub = Buffer.from(PUB, 'base64url');
    const key = crypto.createPrivateKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256',
      d: process.env.VAPID_PRIVATE.trim(), x: b(pub.subarray(1, 33)), y: b(pub.subarray(33)) } });
    const sig = crypto.sign('sha256', Buffer.from(data), { key, dsaEncoding: 'ieee-p1363' });
    const r = await fetch(endpoint, { method: 'POST', body: Buffer.from(body, 'base64'), headers: {
      Authorization: 'vapid t=' + data + '.' + b(sig) + ', k=' + PUB,
      'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream',
      TTL: String(Number(ttl) || 60), Urgency: 'high' } });
    res.status(r.status).end();
  } catch { res.status(500).end(); }
}; 
