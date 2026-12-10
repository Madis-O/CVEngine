const fs = require('fs');
const path = require('path');
app.get('/file', (req, res) => {
  const { name } = req.query;
  const target = path.join('/srv/docs', name);
  fs.readFile(target, (err, d) => res.send(d));
});
