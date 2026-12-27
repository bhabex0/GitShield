const fs = require('fs');
let content = fs.readFileSync('src/pages/Findings.tsx', 'utf8');
// Find the DataTable usage in the ternary and replace with a simple div
const startMarker = '<DataTable';
const endMarker = '/>';
const startIdx = content.indexOf(startMarker);
if (startIdx >= 0) {
  const endIdx = content.indexOf(endMarker, startIdx);
  if (endIdx >= 0) {
    const before = content.slice(0, startIdx);
    const after = content.slice(endIdx + endMarker.length);
    const replacement = '<div className="flex items-center justify-center h-64"><LoadingSpinner size="lg" /></div>';
    content = before + replacement + after;
    fs.writeFileSync('src/pages/Findings.tsx', content);
    console.log('Replaced DataTable with simple div');
  } else {
    console.log('End marker not found');
  }
} else {
  console.log('Start marker not found');
}