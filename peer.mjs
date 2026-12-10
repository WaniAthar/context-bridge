#!/usr/bin/env node
// Terminal peer for pg-context-bridge: pair with a Claude session without Claude Code
// (e.g. from a phone in Termux, or a teammate who just wants to chat with the other Claude).
// Usage: node peer.mjs [name] [peer-ip]      then paste the pairing key when asked (input is hidden).
import readline from 'node:readline';
import { createNode, wrap } from './pair.mjs';

const [name = 'phone', peerHost = null] = process.argv.slice(2);
const port = +(process.env.PAIR_PORT || 7777);

const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: process.stdin.isTTY });
const ask = (q, hidden) => new Promise((ok) => {
  rl.question(q, (a) => { rl.mute = false; if (hidden && process.stdin.isTTY) process.stdout.write('\n'); ok(a); });
  rl.mute = hidden;
});
rl._writeToOutput = (s) => { if (!rl.mute) rl.output.write(s); };

const hex = (await ask('Pairing key (hidden): ', true)).trim();
if (!/^[0-9a-f]{64}$/i.test(hex)) { console.error('That is not a 64-character pairing key.'); process.exit(1); }

const node = await createNode({
  name, peerHost, port,
  key: Buffer.from(hex, 'hex'),
  beaconPort: +(process.env.PAIR_BEACON_PORT || port),
  ttlMin: +(process.env.PAIR_TTL_MIN || 0),
  idleMin: +(process.env.PAIR_IDLE_MIN || 0),
});
console.log(`Paired as "${name}" on port ${port}. Waiting for the other side... (type a message + Enter to send, /quit to leave)`);

let announced = false;
const tick = setInterval(() => {
  if (node.closed) {
    console.log(`\nSession ended: ${node.closeReason}.`);
    process.exit(0);
  }
  const [p] = node.peers();
  if (p && !announced) { announced = true; console.log(`Connected to "${p.name}" at ${p.host}.`); }
  const msgs = node.drain();
  if (msgs.length) console.log('\n' + wrap(msgs) + '\n');
}, 300);

rl.on('line', async (line) => {
  const text = line.trim();
  if (!text) return;
  if (text === '/quit') { clearInterval(tick); await node.close(); return process.exit(0); }
  const [p] = node.peers();
  if (!p) return console.log('No peer connected yet.');
  try {
    const sent = await node.send(p.name, text);
    console.log(sent === text ? `-> sent to ${p.name}` : `-> sent to ${p.name} (masked): ${sent}`);
  } catch (e) {
    console.log('Send failed: ' + e.message);
  }
});
rl.on('close', async () => { await node.close(); process.exit(0); });
