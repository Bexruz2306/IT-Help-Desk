'use strict';
// C2 — "deny by default": har bir marshrut yo ommaviy ro'yxatda, yo requirePermission/requireLogin bilan
// himoyalangan bo'lishi shart. Yangi marshrut himoyasiz qo'shilsa, bu test yiqiladi.
const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const h = require('./helpers');
const { isPublic } = require('../src/authz/rbac');

function collectRoutes(stack, out = []) {
  for (const layer of stack) {
    if (layer.route) {
      const guarded = layer.route.stack.some((l) => l.handle && l.handle.__authz);
      for (const method of Object.keys(layer.route.methods)) out.push({ method: method.toUpperCase(), path: layer.route.path, guarded });
    } else if (layer.handle && Array.isArray(layer.handle.stack)) {
      collectRoutes(layer.handle.stack, out);
    }
  }
  return out;
}

describe('C2: barcha marshrutlar himoyalangan (deny by default)', () => {
  let env;
  let routes;
  before(async () => {
    env = await h.makeApp();
    routes = collectRoutes(env.app.router.stack);
  });

  it('marshrutlar topildi', () => assert.ok(routes.length > 30, String(routes.length)));

  it('ommaviy bo\'lmagan har bir marshrutda avtorizatsiya middleware bor', () => {
    const unguarded = routes.filter((r) => !r.guarded && !isPublic(r.path.replace(/:\w+/g, 'x')));
    assert.deepEqual(unguarded, []);
  });

  it("autentifikatsiyasiz barcha himoyalangan GET marshrutlar 401 qaytaradi", async () => {
    for (const r of routes.filter((x) => x.method === 'GET' && !isPublic(x.path))) {
      const res = await h.request(env.app).get(r.path.replace(/:id/g, '1').replace(/:ref/g, 'abc'));
      assert.equal(res.status, 401, r.path);
    }
  });

  it("noma'lum yo'l autentifikatsiyasiz 401 (ochiq 404 emas)", async () => {
    assert.equal((await h.request(env.app).get('/maxfiy-yol')).status, 401);
  });
});
