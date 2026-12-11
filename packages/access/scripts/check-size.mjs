import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const entryEsm = path.join(pkgRoot, 'dist/esm/index.js');
const MAX_GZIP_BYTES = 15 * 1024; // 15360 bytes

if (!fs.existsSync(entryEsm)) {
  console.error('Missing dist/esm/index.js. Run npm run build first.');
  process.exit(1);
}

const candidateEsbuild = [
  path.resolve(pkgRoot, '../../node_modules/.bin/esbuild'),
  path.resolve(pkgRoot, '../../../biometrics-javascript-sdk/node_modules/.bin/esbuild'),
  path.resolve(pkgRoot, '../../../Smart-Agent/frontend/node_modules/.bin/esbuild'),
].find((p) => fs.existsSync(p));

let minifiedBytes;
let method;

if (candidateEsbuild) {
  minifiedBytes = execFileSync(candidateEsbuild, [
    entryEsm,
    '--bundle',
    '--format=esm',
    '--minify',
    '--target=es2022',
  ]);
  method = `esbuild (${candidateEsbuild})`;
} else {
  const esmDir = path.join(pkgRoot, 'dist/esm');
  const files = fs.readdirSync(esmDir).filter((f) => f.endsWith('.js'));
  const combined = files
    .map((f) => fs.readFileSync(path.join(esmDir, f), 'utf8'))
    .join('\n')
    .replace(/\/\/# sourceMappingURL=.*$/gm, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^\s*\/\/.*$/gm, '')
    .replace(/\s+/g, ' ');
  minifiedBytes = Buffer.from(combined, 'utf8');
  method = 'fallback-concat-min';
}

const gzipped = zlib.gzipSync(minifiedBytes, { level: 9 });
console.log(
  JSON.stringify({
    package: '@verifik/access',
    method,
    minifiedBytes: minifiedBytes.length,
    gzipBytes: gzipped.length,
    budgetBytes: MAX_GZIP_BYTES,
    withinBudget: gzipped.length < MAX_GZIP_BYTES,
  })
);

if (gzipped.length >= MAX_GZIP_BYTES) {
  console.error(`Bundle size ${gzipped.length} bytes exceeds budget ${MAX_GZIP_BYTES} bytes.`);
  process.exit(1);
}
