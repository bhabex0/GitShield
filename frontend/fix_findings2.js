const fs = require('fs');
let lines = fs.readFileSync('src/pages/Findings.tsx', 'utf8').split('\n');

// Fix 1: filters panel header div missing closing tag
for (let i = 240; i < 250; i++) {
  if (lines[i].includes('X className="w-5 h-5"')) {
    lines.splice(i + 3, 0, '              </div>');
    console.log('Added header closing div at line', i+4);
    break;
  }
}

// Fix 2: remove extra closing div in filters panel
for (let i = 245; i < 255; i++) {
  if (lines[i].trim() === '</div>' && lines[i+1].trim() === '</div>' && lines[i+2].trim() === ')}') {
    lines.splice(i, 1);
    console.log('Removed extra closing div at line', i+1);
    break;
  }
}

// Fix 3: bulk action modal map closing
for (let i = 268; i < 275; i++) {
  if (lines[i].trim() === ');') {
    lines[i] = '                ))}';
    console.log('Fixed bulk action modal map closing at line', i+1);
    break;
  }
}

// Fix 4: ternary closing in findings table
for (let i = 340; i < 345; i++) {
  if (lines[i].trim() === ')}') {
    lines[i] = '        ))}';
    console.log('Fixed ternary closing at line', i+1);
    break;
  }
}

// Fix 5: remove extra closing div at end of findings component
for (let i = 345; i < 355; i++) {
  if (lines[i].trim() === '</div>' && lines[i+1].trim() === '</div>' && lines[i+2].trim() === ');') {
    lines.splice(i, 1);
    console.log('Removed extra closing div at line', i+1);
    break;
  }
}

fs.writeFileSync('src/pages/Findings.tsx', lines.join('\n'));
console.log('All Findings fixes applied');