const fs = require('node:fs');
const path = require('node:path');

function validateExtension(root) {
  const manifestPath = path.join(root, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest.manifest_version !== 3) throw new Error('Only Manifest V3 is supported.');

  const resources = new Set();
  const add = (resource) => {
    if (typeof resource === 'string' && resource) resources.add(resource);
  };
  const addIconSet = (icons) => {
    if (typeof icons === 'string') add(icons);
    else if (icons) Object.values(icons).forEach(add);
  };

  addIconSet(manifest.icons);
  if (manifest.action) {
    add(manifest.action.default_popup);
    addIconSet(manifest.action.default_icon);
  }
  if (manifest.background) {
    add(manifest.background.service_worker);
    (manifest.background.scripts || []).forEach(add);
  }
  if (manifest.options_ui) add(manifest.options_ui.page);
  add(manifest.options_page);
  (manifest.content_scripts || []).forEach((script) => {
    (script.js || []).forEach(add);
    (script.css || []).forEach(add);
  });

  for (const resource of resources) {
    if (!fs.existsSync(path.join(root, resource))) throw new Error(`Missing manifest resource: ${resource}`);
  }

  for (const htmlName of ['popup.html', 'options.html']) {
    const htmlPath = path.join(root, htmlName);
    if (!fs.existsSync(htmlPath)) continue;
    const html = fs.readFileSync(htmlPath, 'utf8');
    for (const match of html.matchAll(/(?:src|href)="([^"]+)"/g)) {
      const resource = match[1];
      if (/^(?:https?:|data:|#)/.test(resource)) continue;
      if (!fs.existsSync(path.join(root, resource))) {
        throw new Error(`Missing ${htmlName} resource: ${resource}`);
      }
    }
  }

  for (const size of [16, 48, 128]) {
    const iconPath = path.join(root, 'icons', `icon-${size}.png`);
    const icon = fs.readFileSync(iconPath);
    if (!icon.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) {
      throw new Error(`Invalid PNG signature: ${iconPath}`);
    }
    if (icon.readUInt32BE(16) !== size || icon.readUInt32BE(20) !== size) {
      throw new Error(`Unexpected icon dimensions: ${iconPath}`);
    }
  }

  const executableFiles = [
    'manifest.json',
    'shared.js',
    'background.js',
    'content-script.js',
    'popup.html',
    'popup.js',
    'options.html',
    'options.js',
  ];
  for (const file of executableFiles) {
    const filePath = path.join(root, file);
    if (!fs.existsSync(filePath)) continue;
    const source = fs.readFileSync(filePath, 'utf8');
    for (const forbidden of ['/api/scan-file', 'gitshield.com', 'irm-analyst-token']) {
      if (source.includes(forbidden)) throw new Error(`Forbidden placeholder ${forbidden} in ${file}`);
    }
  }
  for (const file of ['content-script.js', 'popup.js', 'options.js']) {
    const source = fs.readFileSync(path.join(root, file), 'utf8');
    if (source.includes('.innerHTML')) throw new Error(`Unsafe innerHTML use in ${file}`);
  }
  return resources.size;
}

if (require.main === module) {
  const root = path.resolve(process.argv[2] || path.join(__dirname, '..'));
  const count = validateExtension(root);
  console.log(`Validated manifest, HTML references, and PNG icons (${count} manifest resources).`);
}

module.exports = { validateExtension };
