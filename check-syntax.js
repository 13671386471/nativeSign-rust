// Check for syntax issues
const fs = require('fs');
const content = fs.readFileSync('C:/Users/tempuser1/WorkBuddy/2026-07-01-18-04-35/dianju-reader-rs/test-full-sign.js', 'utf8');
const lines = content.split('\n');
let inTemplateLiteral = false;
let parenDepth = 0;
let bracketDepth = 0;

for (let i = 0; i < lines.length; i++) {
  const line = lines[i];
  for (let j = 0; j < line.length; j++) {
    const ch = line[j];
    if (ch === '`') {
      inTemplateLiteral = !inTemplateLiteral;
    }
    if (!inTemplateLiteral) {
      if (ch === '(') parenDepth++;
      if (ch === ')') { parenDepth--; if (parenDepth < 0) console.log('Line '+(i+1)+': extra ) at col '+j); }
      if (ch === '[') bracketDepth++;
      if (ch === ']') bracketDepth--;
    }
  }
  if (i >= 130 && i <= 165 && i % 5 === 0) {
    console.log('Line ' + (i+1) + ': paren=' + parenDepth + ' bracket=' + bracketDepth + ' tmpl=' + inTemplateLiteral);
  }
}
console.log('Final: paren=' + parenDepth + ' bracket=' + bracketDepth);

// Also try to compile in pieces to find exact error
for (let end = 100; end < 170; end += 5) {
  try {
    new Function(lines.slice(0, end).join('\n'));
  } catch(e) {
    console.log('FAIL at line ' + (end+1) + ': ' + e.message.split('\n')[0]);
    // Show context
    const ctxStart = Math.max(0, end-3);
    for (let k = ctxStart; k < Math.min(end+2,lines.length); k++)
      console.log('  L'+(k+1)+': '+lines[k]);
    break;
  }
}
