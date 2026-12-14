import { EventEmitter } from 'node:events';

class RealtimeSecurityBus extends EventEmitter {
  constructor() {
    super();
    this.clients = new Set();
  }

  addClient(res, user = null) {
    const client = { res, user };
    this.clients.add(client);
    const heartbeat = setInterval(() => {
      try {
        res.write(': heartbeat\n\n');
      } catch {
        clearInterval(heartbeat);
        this.clients.delete(client);
      }
    }, 20000);

    res.on('close', () => {
      clearInterval(heartbeat);
      this.clients.delete(client);
    });
  }

  _canReceive(client, payload) {
    const user = client?.user;
    if (!user) return false;
    if (user.role === 'admin') return true;
    if (!payload) return false;
    if (payload.userId && user.id && payload.userId === user.id) return true;
    if (payload.username && user.email) {
      return String(payload.username).trim().toLowerCase() === String(user.email).trim().toLowerCase();
    }
    return false;
  }

  broadcast(eventName, payload) {
    const data = JSON.stringify({
      type: eventName,
      timestamp: new Date().toISOString(),
      payload,
    });
    for (const client of this.clients) {
      if (!this._canReceive(client, payload)) continue;
      try {
        client.res.write(`event: ${eventName}\ndata: ${data}\n\n`);
      } catch {
        this.clients.delete(client);
      }
    }
  }
}

export const realtimeBus = new RealtimeSecurityBus();
