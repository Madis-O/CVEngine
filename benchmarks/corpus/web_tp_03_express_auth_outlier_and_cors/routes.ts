app.use(cors({ origin: '*', credentials: true }));
router.get('/users', requireAuth, listUsers);
router.post('/users', requireAuth, createUser);
router.delete('/users/:id', requireAuth, deleteUser);
router.get('/admin/export', exportDatabase);
