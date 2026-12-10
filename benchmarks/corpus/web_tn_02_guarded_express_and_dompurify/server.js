const fs = require('fs');
const path = require('path');
app.get('/file', (req, res) => {
  const safe = path.basename(req.query.name);
  const target = path.join('/srv/docs', safe);
  fs.readFile(target, (err, d) => res.send(d));
});
