const fs = require('node:fs');
const path = require('node:path');
const { validateExtension } = require('./validate');

const targetBrowser = process.argv[2];
if (!['chrome', 'firefox'].includes(targetBrowser)) {
  console.error('Usage: node scripts/build.js <chrome|firefox>');
  process.exit(1);
}

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'dist', targetBrowser);
const sourceFiles = [
  'background.js',
  'shared.js',
  'content-script.js',
  'content-style.css',
  'popup.html',
  'popup.css',
  'popup.js',
  'options.html',
  'options.css',
  'options.js',
  'icons/icon-16.png',
  'icons/icon-48.png',
  'icons/icon-128.png',
];

fs.rmSync(output, { recursive: true, force: true });
fs.mkdirSync(output, { recursive: true });
for (const relativePath of sourceFiles) {
  const destination = path.join(output, relativePath);
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.copyFileSync(path.join(root, relativePath), destination);
}

const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));
if (targetBrowser === 'firefox') {
  manifest.background = { scripts: ['shared.js', 'background.js'] };
  manifest.browser_specific_settings = {
    gecko: {
      id: 'gitshield@self-hosted.invalid',
      strict_min_version: '115.0',
    },
  };
}
fs.writeFileSync(path.join(output, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
validateExtension(output);
console.log(`Built ${targetBrowser} extension at ${output}`);
