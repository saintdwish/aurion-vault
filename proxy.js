// Meneruskan permintaan /api/* ke Worker backend (aurion-vault-api).
// File lain (index.html, logo, dll.) disajikan sebagai file statis.
export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname.startsWith("/api/")) return env.API.fetch(request);
    return env.ASSETS.fetch(request);
  }
};
