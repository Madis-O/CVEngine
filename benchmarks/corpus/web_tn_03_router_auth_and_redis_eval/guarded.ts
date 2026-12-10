router.use(requireAuth);
router.get('/users', listUsers);
router.post('/users', createUser);
router.get('/admin/export', exportAll);
async function bump(redis: any, script: string, k: string) {
  return await redis.client.eval(script, 1, k);
}
