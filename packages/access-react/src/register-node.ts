import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { setReactRuntime } from './runtime.js';
import type { VerifikReactRuntime } from './types.js';

try {
  const requireFn =
    typeof require === 'function'
      ? require
      : createRequire(pathToFileURL(`${process.cwd()}/package.json`).href);
  const loaded = requireFn('react') as VerifikReactRuntime | undefined;
  if (loaded && typeof loaded.createContext === 'function') {
    setReactRuntime(loaded);
  }
} catch {
  // React peerDependency not installed in this Node environment; fallback runtime remains active.
}
