// Minimal test
function derSeq(a){return a;}
function derOID(s){return s;}
function derSet(a){return a;}
function derUTCTime(d){return d;}

var oidMap = {signingTime:'test'};

// This exact pattern from line 164
var attrST = derSeq([derOID(oidMap.signingTime), derSet([derUTCTime(new Date())])]);

console.log('OK', attrST);
