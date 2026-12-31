import os from 'node:os';
import dotenv from 'dotenv';

dotenv.config();

const lanAddress = Object.values(os.networkInterfaces())
  .flat()
  .find((address) => address && address.family === 'IPv4' && !address.internal)?.address || '127.0.0.1';
const lanClientOrigin = `http://${lanAddress}:5173`;
const configuredOrigins = [process.env.CLIENT_URL, process.env.ALLOWED_ORIGINS]
  .filter(Boolean)
  .flatMap((value) => String(value).split(','))
  .map((value) => value.trim())
  .filter(Boolean);

process.env.HOST = '0.0.0.0';
process.env.CLIENT_URL ||= lanClientOrigin;
process.env.ALLOWED_ORIGINS = [...new Set([...configuredOrigins, lanClientOrigin])].join(',');

await import('./server.js');
