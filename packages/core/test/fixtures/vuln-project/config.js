// Deliberately insecure sample — read as text by Sentinel's tests, never run.
import { execSync } from 'node:child_process';
import crypto from 'node:crypto';

const AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE';
const apiKey = 'prod-9f8a7b6c5d4e3f2a1b0c';
const password = 'hunter2hunter2';

export function run(userInput, dir) {
  eval(userInput); // arbitrary code execution
  execSync(`rm -rf ${dir}`); // shell injection via interpolation
  const token = 'tok_' + Math.random(); // insecure randomness for a token
  const digest = crypto.createHash('md5').update(password).digest('hex'); // weak hash
  return { AWS_ACCESS_KEY_ID, apiKey, token, digest };
}
