'use strict';
const http = require('http');
const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '0.0.0.0';
const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('hello from node http\n');
});
server.listen(port, host, () => console.log('listening on ' + host + ':' + port));
