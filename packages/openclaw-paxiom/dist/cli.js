#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const guardBin = require.resolve('@paxiom/x402-guard/bin/paxiom-x402-guard.mjs');
const args = process.argv.slice(2);
const effectiveArgs = args.length > 0 ? args : ['proxy', '--port', '4020', '--model', 'paxiom/monad-1'];

const child = spawn(process.execPath, [guardBin, ...effectiveArgs], { stdio: 'inherit' });
child.on('exit', (code) => process.exit(code ?? 0));
