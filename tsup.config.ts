import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    cli: 'src/cli.ts',
  },
  format: ['esm'],
  dts: {
    entry: {
      index: 'src/index.ts',
    },
  },
  sourcemap: false,
  clean: true,
  target: 'node20',
  platform: 'node',
  splitting: true,
});
