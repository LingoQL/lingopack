'use strict';

const http = require('http');
const { greeting } = require('local-greeter');

const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '0.0.0.0';

const server = http.createServer((req, res) => {
  const path = (req.url || '/').split('?')[0];
  if (path === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', greeting }));
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end(greeting + '\n');
});

server.listen(port, host, () => {
  console.log('listening on ' + host + ':' + port);
});
