import { mkdirSync, copyFileSync } from 'node:fs';
import { resolve } from 'node:path';

const targetDir = resolve('dist/src/ui');
mkdirSync(targetDir, { recursive: true });
copyFileSync(resolve('src/ui/index.html'), resolve(targetDir, 'index.html'));
copyFileSync(resolve('src/ui/styles.css'), resolve(targetDir, 'styles.css'));
