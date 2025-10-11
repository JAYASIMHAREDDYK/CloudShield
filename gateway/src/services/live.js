import { Server } from 'socket.io';
import { createAdapter } from '@socket.io/redis-adapter';

export async function liveEvents({ server, redis, env, auth, log }) {
  const pub = redis.duplicate();
  const sub = redis.duplicate();
  for (const client of [pub, sub]) client.on('error', () => log.warn('Live event Redis connection failed'));
  await Promise.all([pub.connect(), sub.connect()]);
  const io = new Server(server, {
    adapter: createAdapter(pub, sub), serveClient: false, transports: ['websocket'],
    maxHttpBufferSize: 4096, connectTimeout: 5000,
    allowRequest(req, done) {
      const origin = req.headers.origin;
      let allowed = !origin || env.CORS_ORIGINS.includes(origin);
      if (!allowed) {
        try { allowed = new URL(origin).host === req.headers.host; } catch { /* invalid origin */ }
      }
      done(null, allowed && io.engine.clientsCount < 250);
    },
  });
  io.use(async (socket, next) => {
    try {
      const identity = await auth(socket.handshake.auth?.token);
      socket.data = { email: identity.user.email, expiry: identity.expiry };
      next();
    } catch { next(new Error('Authentication required')); }
  });
  io.on('connection', socket => {
    socket.join('operators');
    const expiry = setTimeout(() => socket.disconnect(true), Math.max(0, socket.data.expiry * 1000 - Date.now()));
    socket.once('disconnect', () => clearTimeout(expiry));
  });
  let checking = false;
  const interval = setInterval(async () => {
    if (checking) return;
    checking = true;
    try {
      for (const socket of io.of('/').sockets.values()) {
        try { await auth(socket.handshake.auth.token); }
        catch { socket.disconnect(true); }
      }
    } finally { checking = false; }
  }, 30000).unref();
  return {
    publish: (name, data) => io.to('operators').emit(name, data),
    async close() {
      clearInterval(interval);
      await io.close();
      pub.destroy();
      sub.destroy();
    },
  };
}
