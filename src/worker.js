const json = (d, status = 200, headers = {}) => Response.json(d, { status, headers });
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
async function hmac(msg, secret) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
const cookie = (v, age) => ({ 'set-cookie': `s=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}` });
async function loggedIn(req, env) {
  const [exp, sig] = (req.headers.get('cookie')?.match(/(?:^|; )s=([^;]+)/)?.[1] || '').split('.');
  return Number(exp) > Date.now() && sig === await hmac(exp, env.SESSION_SECRET);
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url), path = url.searchParams.has('p') ? '/api/' + url.searchParams.get('p') : url.pathname;
    if (path === '/api/config') return json({ siteKey: env.TURNSTILE_SITE_KEY });
    if (req.method === 'POST' && req.headers.get('origin') !== url.origin) return json({ error: 'Ditolak.' }, 403);
    const body = req.method === 'POST' ? await req.json().catch(() => ({})) : {};

    if ((path === '/api/login' || path === '/api/register') && req.method === 'POST') {
      const ip = req.headers.get('cf-connecting-ip') || 'lokal';
      if (!(await env.LIMITER.limit({ key: ip })).success) return json({ error: 'Terlalu banyak percobaan. Tunggu 1 menit.' }, 429);
      const v = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        body: new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: body.token || '', remoteip: ip }),
      }).then(r => r.json());
      if (!v.success) return json({ error: 'Verifikasi keamanan gagal. Coba lagi.' }, 403);
      if (path === '/api/register') {
        const reg = await fetch(`${env.SUPABASE_URL}/auth/v1/signup`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', apikey: env.SUPABASE_ANON_KEY },
          body: JSON.stringify({ email: body.user, password: body.pass }),
        });
        if (!reg.ok) return json({ error: 'Pendaftaran gagal. Cek email, pakai kata sandi lebih panjang, atau coba lagi nanti.' }, 400);
        const made = await reg.json();
        return json({ message: made.access_token ? 'Akun dibuat. Silakan masuk.' : 'Cek email kamu untuk konfirmasi, lalu masuk.' });
      }
      const auth = await fetch(`${env.SUPABASE_URL}/auth/v1/token?grant_type=password`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', apikey: env.SUPABASE_ANON_KEY },
        body: JSON.stringify({ email: body.user, password: body.pass }),
      });
      if (!auth.ok) return json({ error: 'Email atau kata sandi salah.' }, 401);
      const exp = String(Date.now() + 864e5);
      return json({ ok: true }, 200, cookie(`${exp}.${await hmac(exp, env.SESSION_SECRET)}`, 86400));
    }

    if (!(await loggedIn(req, env))) return json({ error: 'Silakan masuk dulu.' }, 401);
    if (path === '/api/me') return json({ ok: true });
    if (path === '/api/logout') return json({ ok: true }, 200, cookie('', 0));

    if (path === '/api/sign') {
      const p = { allowed_formats: 'jpg,png,webp', folder: 'kaoru', timestamp: Math.floor(Date.now() / 1000) };
      const str = Object.entries(p).map(([k, v]) => `${k}=${v}`).join('&') + env.CLOUDINARY_API_SECRET;
      const signature = hex(await crypto.subtle.digest('SHA-1', enc.encode(str)));
      return json({
        url: `https://api.cloudinary.com/v1_1/${env.CLOUDINARY_CLOUD}/image/upload`,
        fields: { ...p, api_key: env.CLOUDINARY_API_KEY, signature },
      });
    }

    if (path === '/api/chat' && Array.isArray(body.messages)) {
      // Format OpenAI-compatible. Ubah di sini jika API kamu berbeda.
      const r = await fetch(env.AI_API_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${env.AI_API_KEY}` },
        body: JSON.stringify({
          model: env.AI_MODEL,
          messages: [{ role: 'system', content: 'Kamu Kaoru AI, asisten yang ramah. Jawab dalam bahasa pengguna.' },
            ...body.messages.slice(-12).filter(m => m.role === 'user' || m.role === 'assistant')],
        }),
      });
      const d = await r.json().catch(() => null);
      const reply = d?.choices?.[0]?.message?.content;
      return reply ? json({ reply }) : json({ error: `API AI gagal menjawab (kode ${r.status}).` }, 502);
    }
    return json({ error: 'Tidak ditemukan.' }, 404);
  },
};
