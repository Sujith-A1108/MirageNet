const express = require('express');
const app = express();
const PORT = 4001;

app.use(express.json());

app.get('/api/records', (req, res) => {
  res.json({
    source: 'REAL_BACKEND',
    records: [
      { id: 101, name: 'Q4 Network Audit Report', status: 'APPROVED' },
      { id: 102, name: 'Standard Gateway Policy v2', status: 'ACTIVE' }
    ]
  });
});

app.get('/api/keys', (req, res) => {
  res.json({
    source: 'REAL_BACKEND',
    message: 'Standard user access granted; no elevated keys exposed.'
  });
});

const server = app.listen(PORT, () => {
  console.log(`[REAL-API] Listening on http://localhost:${PORT}`);
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
process.on('SIGINT', () => server.close(() => process.exit(0)));