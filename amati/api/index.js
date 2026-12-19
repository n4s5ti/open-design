import http from 'node:http';
import { handle } from '../lib/app.js';

const server = http.createServer((request, response) => {
  handle(request, response).catch((error) => {
    console.error('[design] Request failed:', error instanceof Error ? error.message : error);
    if (response.headersSent) {
      response.destroy();
      return;
    }
    response.writeHead(500, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'private, no-store, max-age=0',
    });
    response.end('Something went wrong.\n');
  });
});

export default server;
