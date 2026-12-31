import http from 'node:http';
import { createHandler } from './app.mjs';

const port = Number(process.env.PORT ?? 8787);
const server = http.createServer(createHandler());

server.listen(port, '127.0.0.1', () => {
  console.log(`MCP OAuth 2.1 demo listening on http://127.0.0.1:${port}`);
  console.log('Routes: /.well-known/oauth-*, /oauth/{register,authorize,token,revoke}, /api/v1/mcp');
});
