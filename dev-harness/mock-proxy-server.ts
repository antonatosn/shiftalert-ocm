import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import type { Duplex } from 'node:stream';
import { fileURLToPath } from 'node:url';

export interface MockProxyAuthConfig {
  readonly username: string;
  readonly password: string;
}

export interface MockProxyServerOptions {
  readonly port?: number;
  readonly host?: string;
  readonly auth?: MockProxyAuthConfig;
  readonly username?: string;
  readonly password?: string;
  readonly realm?: string;
}

export interface ProxiedRequestLog {
  readonly type: 'http' | 'connect';
  readonly method: string;
  readonly target: string;
  readonly authorized: boolean;
  readonly username: string | null;
  readonly statusCode: number;
  readonly timestamp: string;
}

export interface MockProxyServer {
  readonly url: string;
  readonly host: string;
  readonly port: number;
  readonly close: () => Promise<void>;
  readonly getProxiedRequests: () => readonly ProxiedRequestLog[];
  readonly getRequestCount: () => number;
  readonly reset: () => void;
}

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

function safeTimingEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseBasicProxyAuth(headerValue: string | undefined): {
  readonly username: string;
  readonly password: string;
} | null {
  if (headerValue === undefined) {
    return null;
  }
  const match = /^Basic\s+(\S+)$/i.exec(headerValue.trim());
  if (match === null) {
    return null;
  }
  const encoded = match[1];
  if (encoded === undefined) {
    return null;
  }
  const decoded = Buffer.from(encoded, 'base64').toString('utf8');
  const colonIdx = decoded.indexOf(':');
  if (colonIdx === -1) {
    return null;
  }
  return {
    username: decoded.slice(0, colonIdx),
    password: decoded.slice(colonIdx + 1),
  };
}

function parseConnectAuthority(authority: string): {
  readonly host: string;
  readonly port: number;
} | null {
  const trimmed = authority.trim();
  if (trimmed.length === 0) {
    return null;
  }

  if (trimmed.startsWith('[')) {
    const closeBracket = trimmed.indexOf(']');
    if (closeBracket === -1) {
      return null;
    }
    const host = trimmed.slice(1, closeBracket);
    const rest = trimmed.slice(closeBracket + 1);
    if (rest.length === 0) {
      return { host, port: 443 };
    }
    if (!rest.startsWith(':')) {
      return null;
    }
    const port = Number.parseInt(rest.slice(1), 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
    return { host, port };
  }

  const colonIdx = trimmed.lastIndexOf(':');
  if (colonIdx === -1) {
    return { host: trimmed, port: 443 };
  }

  const host = trimmed.slice(0, colonIdx);
  const portStr = trimmed.slice(colonIdx + 1);
  if (host.length === 0 || !/^\d+$/.test(portStr)) {
    return null;
  }
  const port = Number.parseInt(portStr, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  return { host, port };
}

function buildForwardHeaders(
  incomingHeaders: http.IncomingHttpHeaders,
  targetHost: string,
): http.OutgoingHttpHeaders {
  const headers: http.OutgoingHttpHeaders = {};
  for (const [key, value] of Object.entries(incomingHeaders)) {
    const lower = key.toLowerCase();
    if (value === undefined || HOP_BY_HOP_HEADERS.has(lower)) {
      continue;
    }
    headers[key] = value;
  }
  headers.host = targetHost;
  return headers;
}

function sendHttp407(res: http.ServerResponse, realm: string): void {
  const body = JSON.stringify({
    error: 'Proxy Authentication Required',
  });
  res.writeHead(407, 'Proxy Authentication Required', {
    'Proxy-Authenticate': `Basic realm="${realm}"`,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(body)),
    Connection: 'close',
  });
  res.end(body);
}

function sendSocketHttpError(
  socket: Duplex,
  statusLine: string,
  extraHeaders: readonly string[] = [],
): void {
  if (socket.destroyed || !socket.writable) {
    return;
  }
  const lines = [statusLine, ...extraHeaders, 'Connection: close', 'Content-Length: 0', '', ''];
  socket.write(lines.join('\r\n'));
  socket.end();
}

export async function createMockProxyServer(
  options: MockProxyServerOptions = {},
): Promise<MockProxyServer> {
  const host = options.host ?? '127.0.0.1';
  const requestedPort = options.port ?? 0;
  const realm = options.realm ?? 'MockProxy';

  const resolvedAuth: MockProxyAuthConfig | null =
    options.auth ??
    (options.username !== undefined && options.password !== undefined
      ? { username: options.username, password: options.password }
      : null);

  const proxiedRequests: ProxiedRequestLog[] = [];
  const activeTunnelSockets = new Set<Duplex>();

  const checkProxyAuth = (
    req: http.IncomingMessage,
  ): { readonly ok: boolean; readonly username: string | null } => {
    const rawHeader = req.headers['proxy-authorization'];
    const parsed = parseBasicProxyAuth(rawHeader);
    if (resolvedAuth === null) {
      return { ok: true, username: parsed?.username ?? null };
    }
    if (parsed === null) {
      return { ok: false, username: null };
    }
    const ok =
      safeTimingEqual(parsed.username, resolvedAuth.username) &&
      safeTimingEqual(parsed.password, resolvedAuth.password);
    return { ok, username: parsed.username };
  };

  const logRequest = (
    type: 'http' | 'connect',
    method: string,
    target: string,
    authorized: boolean,
    username: string | null,
    statusCode: number,
  ): void => {
    proxiedRequests.push({
      type,
      method,
      target,
      authorized,
      username,
      statusCode,
      timestamp: new Date().toISOString(),
    });
  };

  const server = http.createServer((req, res) => {
    const method = req.method ?? 'GET';
    const rawUrl = req.url ?? '';

    const authResult = checkProxyAuth(req);
    if (!authResult.ok) {
      logRequest('http', method, rawUrl, false, authResult.username, 407);
      req.resume();
      sendHttp407(res, realm);
      return;
    }

    let targetUrl: URL;
    try {
      targetUrl = new URL(rawUrl);
    } catch {
      logRequest('http', method, rawUrl, true, authResult.username, 400);
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Proxy Request: expected absolute URL');
      return;
    }

    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      logRequest('http', method, rawUrl, true, authResult.username, 400);
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(`Unsupported proxy protocol: ${targetUrl.protocol}`);
      return;
    }

    const isHttps = targetUrl.protocol === 'https:';
    const targetPort =
      targetUrl.port.length > 0 ? Number.parseInt(targetUrl.port, 10) : isHttps ? 443 : 80;
    const forwardHeaders = buildForwardHeaders(req.headers, targetUrl.host);

    const requestFn = isHttps ? https.request : http.request;
    const upstreamReq = requestFn(
      {
        hostname: targetUrl.hostname,
        port: targetPort,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method,
        headers: forwardHeaders,
      },
      (upstreamRes) => {
        const statusCode = upstreamRes.statusCode ?? 502;
        logRequest('http', method, targetUrl.toString(), true, authResult.username, statusCode);
        const responseHeaders: http.OutgoingHttpHeaders = {};
        for (const [key, value] of Object.entries(upstreamRes.headers)) {
          if (value !== undefined && !HOP_BY_HOP_HEADERS.has(key.toLowerCase())) {
            responseHeaders[key] = value;
          }
        }
        res.writeHead(statusCode, upstreamRes.statusMessage, responseHeaders);
        upstreamRes.pipe(res);
      },
    );

    upstreamReq.on('error', (err) => {
      logRequest('http', method, targetUrl.toString(), true, authResult.username, 502);
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(`Bad Gateway: ${err.message}`);
      } else {
        res.destroy(err);
      }
    });

    req.on('aborted', () => {
      upstreamReq.destroy();
    });

    req.pipe(upstreamReq);
  });

  server.on('connect', (req, clientSocket, head) => {
    const rawTarget = req.url ?? '';
    activeTunnelSockets.add(clientSocket);
    clientSocket.once('close', () => {
      activeTunnelSockets.delete(clientSocket);
    });
    clientSocket.on('error', () => {
      if (!clientSocket.destroyed) {
        clientSocket.destroy();
      }
    });

    const authResult = checkProxyAuth(req);
    if (!authResult.ok) {
      logRequest('connect', 'CONNECT', rawTarget, false, authResult.username, 407);
      sendSocketHttpError(clientSocket, 'HTTP/1.1 407 Proxy Authentication Required', [
        `Proxy-Authenticate: Basic realm="${realm}"`,
      ]);
      return;
    }

    const authority = parseConnectAuthority(rawTarget);
    if (authority === null) {
      logRequest('connect', 'CONNECT', rawTarget, true, authResult.username, 400);
      sendSocketHttpError(clientSocket, 'HTTP/1.1 400 Bad Request');
      return;
    }

    let established = false;
    const targetSocket = net.connect({
      host: authority.host,
      port: authority.port,
    });
    activeTunnelSockets.add(targetSocket);

    targetSocket.once('close', () => {
      activeTunnelSockets.delete(targetSocket);
    });

    targetSocket.once('connect', () => {
      established = true;
      logRequest('connect', 'CONNECT', rawTarget, true, authResult.username, 200);
      if (clientSocket.destroyed || !clientSocket.writable) {
        targetSocket.destroy();
        return;
      }
      clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: MockProxy\r\n\r\n');
      if (head.length > 0) {
        targetSocket.write(head);
      }
      targetSocket.pipe(clientSocket);
      clientSocket.pipe(targetSocket);
    });

    targetSocket.on('error', () => {
      if (!established) {
        logRequest('connect', 'CONNECT', rawTarget, true, authResult.username, 502);
        sendSocketHttpError(clientSocket, 'HTTP/1.1 502 Bad Gateway');
      } else if (!clientSocket.destroyed) {
        clientSocket.destroy();
      }
      if (!targetSocket.destroyed) {
        targetSocket.destroy();
      }
    });

    clientSocket.once('close', () => {
      if (!targetSocket.destroyed) {
        targetSocket.destroy();
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(requestedPort, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  const address = server.address();
  if (address === null || typeof address === 'string') {
    throw new Error('Failed to resolve bound port for Mock Proxy server');
  }

  const boundPort = address.port;
  const proxyUrl = `http://${host}:${String(boundPort)}`;

  const close = (): Promise<void> =>
    new Promise((resolve, reject) => {
      for (const socket of activeTunnelSockets) {
        if (!socket.destroyed) {
          socket.destroy();
        }
      }
      activeTunnelSockets.clear();
      server.closeAllConnections();
      server.close((err) => {
        if (err !== undefined) {
          reject(err);
          return;
        }
        resolve();
      });
    });

  return {
    url: proxyUrl,
    host,
    port: boundPort,
    close,
    getProxiedRequests: () => [...proxiedRequests],
    getRequestCount: () => proxiedRequests.length,
    reset: () => {
      proxiedRequests.length = 0;
    },
  };
}

function getCliArgValue(args: readonly string[], flag: string): string | undefined {
  const index = args.indexOf(flag);
  if (index === -1) {
    return undefined;
  }
  return args[index + 1];
}

function isDirectCliInvocation(metaUrl: string): boolean {
  const entry = process.argv[1];
  if (entry === undefined || entry.length === 0) {
    return false;
  }
  const modulePath = fileURLToPath(metaUrl);
  const resolvedEntry = fs.existsSync(entry) ? fs.realpathSync(entry) : path.resolve(entry);
  const resolvedModule = fs.existsSync(modulePath)
    ? fs.realpathSync(modulePath)
    : path.resolve(modulePath);

  if (process.platform === 'win32') {
    return resolvedEntry.toLowerCase() === resolvedModule.toLowerCase();
  }
  return resolvedEntry === resolvedModule;
}

async function runCli(): Promise<void> {
  const args = process.argv.slice(2);
  const portArg = getCliArgValue(args, '--port') ?? process.env['PROXY_MOCK_PORT'];
  const hostArg = getCliArgValue(args, '--host') ?? process.env['PROXY_MOCK_HOST'];
  const usernameArg = getCliArgValue(args, '--username') ?? process.env['PROXY_MOCK_USER'];
  const passwordArg = getCliArgValue(args, '--password') ?? process.env['PROXY_MOCK_PASS'];
  const parsedPort = portArg !== undefined ? Number.parseInt(portArg, 10) : 8888;

  const instance = await createMockProxyServer({
    port: Number.isNaN(parsedPort) ? 8888 : parsedPort,
    ...(hostArg !== undefined ? { host: hostArg } : {}),
    ...(usernameArg !== undefined && passwordArg !== undefined
      ? { auth: { username: usernameArg, password: passwordArg } }
      : {}),
  });

  process.stdout.write(`[mock-proxy-server] Listening on ${instance.url}\n`);

  const shutdown = (): void => {
    void instance.close().then(() => {
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (isDirectCliInvocation(import.meta.url)) {
  void runCli();
}
