import app from '../src/worker.js';

// Pembatas sederhana per instance. Tambahkan juga aturan rate limit di Vercel Firewall.
const hits = new Map();
const LIMITER = {
  async limit({ key }) {
    const now = Date.now();
    const list = (hits.get(key) || []).filter(t => now - t < 60000);
    list.push(now);
    hits.set(key, list);
    return { success: list.length <= 5 };
  },
};

export default {
  fetch(request) {
    const headers = new Headers(request.headers);
    headers.set('cf-connecting-ip', request.headers.get('x-real-ip') || 'lokal');
    return app.fetch(new Request(request, { headers }), { ...process.env, LIMITER });
  },
};
