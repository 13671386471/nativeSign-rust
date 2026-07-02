// 端到端验证 PDF 数字签名流程
const crypto = require('crypto');
const fs = require('fs');

// ========== DER 编码工具 ==========
function derLen(len) {
  if (len < 128) return Buffer.from([len]);
  var tmp = []; var v = len;
  while (v > 0) { tmp.unshift(v & 0xff); v >>>= 8; }
  return Buffer.from([0x80 | tmp.length, ...tmp]);
}
function _derTag(tag, content) {
  var le = derLen(content.length);
  return Buffer.from([tag, ...le, ...content]);
}
function derOID(oid) {
  var parts = oid.split('.').map(Number);
  var out = [40 * parts[0] + parts[1]];
  for (var i = 2; i < parts.length; i++) {
    var v = parts[i]; var enc = [];
    enc.unshift(v & 0x7f); v >>= 7;
    while (v > 0) { enc.unshift((v & 0x7f) | 0x80); v >>= 7; }
    out.push(...enc);
  }
  return _derTag(0x06, out);
}
function derInt(val) {
  if (val === 0) return Buffer.from([0x02, 0x01, 0x00]);
  var tmp = []; var v = BigInt(val);
  while (v > 0n) { tmp.unshift(Number(v & 0xffn)); v >>= 8n; }
  if (tmp[0] & 0x80) tmp.unshift(0x00);
  return _derTag(0x02, Buffer.from(tmp));
}
function derSeq(children) { return _derTag(0x30, Buffer.concat(children)); }
function derSet(children) { return _derTag(0x31, Buffer.concat(children)); }
function derOctetStr(data) { return _derTag(0x04, Buffer.isBuffer(data)?data:Buffer.from(data)); }
function derNull() { return Buffer.from([0x05, 0x00]); }
function derBitStr(data) { return _derTag(0x03, [0x00, ...(Buffer.isBuffer(data)?data:Buffer.from(data))]); }
function derExplicit(tagNum, content) { return _derTag(0xa0 | tagNum, Buffer.isBuffer(content)?content:Buffer.from(content)); }
function derUTCTime(d) {
  var s = d.getUTCFullYear().toString().slice(-2) +
    String(d.getUTCMonth()+1).padStart(2,'0') + String(d.getUTCDate()).padStart(2,'0') +
    String(d.getUTCHours()).padStart(2,'0') + String(d.getUTCMinutes()).padStart(2,'0') +
    String(d.getUTCSeconds()).padStart(2,'0') + 'Z';
  return _derTag(0x17, Buffer.from(s));
}

// ========== Step 1: 生成 X.509 v3 自签名证书 ==========
console.log('=== Step 1: 生成 X.509 v3 自签名证书 ===');
const keyPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 65537 });
const spki = keyPair.publicKey.export({ type: 'spki', format: 'der' });
const skiHash = crypto.createHash('sha1').update(spki).digest();
const serial = crypto.randomBytes(8);

const now = new Date();
const notAfter = new Date(now.getTime() + 365*24*3600*1000);

// DN
const dn = derSeq([
  derSet([derSeq([derOID('2.5.4.6'), Buffer.from('CN')])]),
  derSet([derSeq([derOID('2.5.4.10'), Buffer.from('DianjuReader-RS')])]),
  derSet([derSeq([derOID('2.5.4.3'), Buffer.from('Dianju Demo CA')])])
]);

// v3 扩展（按 DER 编码字节升序排列）
const extSKI = derSeq([derOID('2.5.29.14'), derOctetStr(skiHash)]);
const extKU = derSeq([derOID('2.5.29.15'), Buffer.from([0x01,0x01,0xff]), derOctetStr(Buffer.from([0x03,0x02,0x07,0x80]))]);
const extBC = derSeq([derOID('2.5.29.19'), Buffer.from([0x01,0x01,0xff]), derOctetStr(Buffer.from([0x30,0x00]))]);

const extensions = derExplicit(3, derSet([extSKI, extKU, extBC]));

const tbsCert = derSeq([
  derExplicit(0, derInt(2)),
  derOctetStr(serial),
  derSeq([derOID('1.2.840.113549.1.1.11'), derNull()]),
  dn,
  derSeq([derUTCTime(now), derUTCTime(notAfter)]),
  dn,
  spki,
  extensions
]);

const sig = crypto.sign('sha256WithRSAEncryption', tbsCert, keyPair.privateKey);
const cert = derSeq([tbsCert, derSeq([derOID('1.2.840.113549.1.1.11'), derNull()]), derBitStr(sig)]);

console.log('证书大小:', cert.length, 'bytes');

// 验证证书可解析
try {
  const x509 = new crypto.X509Certificate(cert);
  console.log('[OK] X.509 证书解析成功');
  console.log('  Subject:', x509.subject);
  console.log('  Issuer:', x509.issuer);
  console.log('  Serial:', x509.serialNumber);
  console.log('  KeyUsage:', JSON.stringify(x509.keyUsage));
  console.log('  CA:', x509.ca);
} catch(e) {
  console.error('[FAIL] 证书解析失败:', e.message);
}

// ========== Step 2: 构建 CMS/PKCS#7 签名 ==========
console.log('\n=== Step 2: 构建 CMS/PKCS#7 ===');

// SignedAttributes (按 OID 排序)
const attrCT = derSeq([derOID('1.2.840.113549.1.9.3'), derSet([derOID('1.2.840.113549.1.7.1')])]);
const attrMD = derSeq([derOID('1.2.840.113549.1.9.4'), derSet([derOctetStr(crypto.createHash('sha256').update('test-msg').digest())])]);
const attrST = derSeq([derOID('1.2.840.113549.1.9.5'), derSet([derUTCTime(new Date())])]);

const signedAttrsSet = derSet([attrCT, attrMD, attrST]); // tag=0x31
const sigValue = crypto.sign('sha256WithRSAEncryption', signedAttrsSet, keyPair.privateKey);

// [0] IMPLICIT
const signedAttrsImplicit = Buffer.from(signedAttrsSet);
signedAttrsImplicit[0] = 0xa0;

const issuerDN = derSeq([
  derSet([derSeq([derOID('2.5.4.6'), Buffer.from('CN')])]),
  derSet([derSeq([derOID('2.5.4.10'), Buffer.from('DianjuReader-RS')])]),
  derSet([derSeq([derOID('2.5.4.3'), Buffer.from('Dianju Demo CA')])])
]);

const signerInfo = derSeq([
  derInt(1),
  derSeq([issuerDN, derOctetStr(serial)]),
  derSeq([derOID('2.16.840.1.101.3.4.2.1'), derNull()]),
  signedAttrsImplicit,
  derSeq([derOID('1.2.840.113549.1.1.11'), derNull()]),
  derOctetStr(sigValue)
]);

const signedData = derSeq([
  derInt(1),
  derSet([derSeq([derOID('2.16.840.1.101.3.4.2.1'), derNull())]),
  derSeq([derOID('1.2.840.113549.1.7.1')]),
  derExplicit(0, derSet([cert])),
  derSet([signerInfo])
]);

const cms = derSeq([
  derOID('1.2.840.113549.1.7.2'),
  derExplicit(0, signedData)
]);

console.log('CMS 大小:', cms.length, 'bytes');

// 验证签名
try {
  const ok = crypto.verify(null, signedAttrsSet, keyPair.publicKey, sigValue);
  console.log('[OK] RSA 签名验证:', ok ? 'PASS' : 'FAIL');
} catch(e) {
  console.error('[FAIL] 验证异常:', e.message);
}

// ========== Step 3: 构建最小签章 PDF ==========
console.log('\n=== Step 3: 构建最小签名 PDF ===');

const PLACEHOLDER_SIZE = 8192;
const PLACEHOLDER_HEX_LEN = PLACEHOLDER_SIZE * 2;
const BR_TEMPLATE = '[0000000000 0000000000 0000000000 0000000000]';
const PH_HEX = '0'.repeat(PLACEHOLDER_HEX_LEN);

const signTime = now.toISOString().replace(/[-:]/g,'').split('.')[0] + "+08'00'";

const objs = [];
objs.push('1 0 obj\n<< /Type /Catalog /AcroForm 2 0 R /Pages 3 0 R >>\nendobj\n');
objs.push('2 0 obj\n<< /Fields [4 0 R] /SigFlags 3 >>\nendobj\n'); 
objs.push('3 0 obj\n<< /Type /Pages /Kids [5 0 R] /Count 1 >>\nendobj\n');
objs.push('4 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /Rect [100 400 250 550] /V 6 0 R /T (Sig0) /P 5 0 R /AP << /N 7 0 R >> /DA (/Helvetica 12 Tf 0 g) >>\nendobj\n');
objs.push('5 0 obj\n<< /Type /Page /Parent 3 0 R /MediaBox [0 0 595 842] /Annots [4 0 R] /Resources << >> >>\nendobj\n');

const apContent = 'q\nBT\n/F1 12 Tf\n0 10 Td\n(Signed by DianjuReader-RS) Tj\nET\nQ';
objs.push('7 0 obj\n<< /Type /XObject /Subtype /Form /BBox [0 0 200 20] /Length ' + apContent.length + ' >>\nstream\n' + apContent + '\nendstream\nendobj\n');

objs.push('6 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange ' + BR_TEMPLATE + ' /Contents <' + PH_HEX + '> /M (D:' + signTime + ') /Name (DianjuReader-RS) /Reason (Test Signature) >>\nendobj\n');

let pdfBody = '';
let offsets = {};
for (let i = 0; i < objs.length; i++) {
  offsets[i+1] = Buffer.byteLength(pdfBody, 'latin1');
  pdfBody += objs[i];
}

const xrefOffset = Buffer.byteLength(pdfBody, 'latin1');
let xref = 'xref\n0 8\n';
xref += '0000000000 65535 f \r\n';
for (let i = 1; i <= 7; i++) xref += String(offsets[i]).padStart(10,'0') + ' 00000 n \r\n';
const trailerStr = 'trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n' + xrefOffset + '\n%%EOF';

let fullPdf = pdfBody + xref + trailerStr;
const pdfBuf = Buffer.from(fullPdf, 'latin1');
console.log('PDF 大小:', pdfBuf.length, 'bytes');

// 定位占位符
const brIdx = pdfBuf.indexOf('/ByteRange ' + BR_TEMPLATE);
const contentsIdx = pdfBuf.indexOf('/Contents <' + PH_HEX + '>');
console.log('ByteRange @', brIdx, ', Contents @', contentsIdx);

if (brIdx < 0 || contentsIdx < 0) {
  console.error('[FAIL] 找不到占位符!');
  process.exit(1);
}

const ltPos = pdfBuf.indexOf('<', contentsIdx);
const gtPos = pdfBuf.indexOf('>', ltPos + 1);
console.log('< @', ltPos, '> @', gtPos);

// ByteRange 计算
const br_off1 = 0;
const br_len1 = ltPos + 1;
const br_off2 = gtPos + 1;
const br_len2 = pdfBuf.length - br_off2;
console.log('ByteRange: [' + [br_off1,br_len1,br_off2,br_len2].join(' ') + ']');

// 边界验证
console.log('边界<:', String.fromCharCode(pdfBuf[br_len1-1]), '(应为 <)');
console.log('边界>:', String.fromCharCode(pdfBuf[br_off2-1]), '(应为 >)');

// 计算文档哈希
const seg1 = pdfBuf.slice(br_off1, br_off1 + br_len1);
const seg2 = pdfBuf.slice(br_off2, br_off2 + br_len2);
const docHash = crypto.createHash('sha256').update(Buffer.concat([seg1, seg2])).digest();

// 用真实哈希重建 CMS
const realAttrMD = derSeq([derOID('1.2.840.113549.1.9.4'), derSet([derOctetStr(docHash)])]);
const realAttrST = derSeq([derOID('1.2.840.113549.1.9.5'), derSet([derUTCTime(new Date())])]);
const realSignedAttrsSet = derSet([attrCT, realAttrMD, realAttrST]);
const realSigValue = crypto.sign('sha256WithRSAEncryption', realSignedAttrsSet, keyPair.privateKey);
const realSignedAttrsImpl = Buffer.from(realSignedAttrsSet);
realSignedAttrsImpl[0] = 0xa0;

const realSignerInfo = derSeq([
  derInt(1), derSeq([issuerDN, derOctetStr(serial)]),
  derSeq([derOID('2.16.840.1.101.3.4.2.1'), derNull()]),
  realSignedAttrsImpl,
  derSeq([derOID('1.2.840.113549.1.1.11'), derNull()]),
  derOctetStr(realSigValue)
]);
const realSignedData = derSeq([
  derInt(1),
  derSet([derSeq([derOID('2.16.840.1.101.3.4.2.1'), derNull())]),
  derSeq([derOID('1.2.840.113549.1.7.1')]),
  derExplicit(0, derSet([cert])),
  derSet([realSignerInfo])
]);
const realCms = derSeq([derOID('1.2.840.113549.1.7.2'), derExplicit(0, realSignedData)]);

console.log('实际 CMS 大小:', realCms.length, 'bytes');
if (realCms.length > PLACEHOLDER_SIZE) {
  console.error('[FAIL] CMS 超出占位符! 需要', realCms.length, '>', PLACEHOLDER_SIZE);
}

// 注入 CMS hex
const cmsHex = realCms.toString('hex').padEnd(PH_HEX.length, '0');
pdfBuf.write(cmsHex, ltPos + 1, PH_HEX.length, 'ascii');

// 注入 ByteRange
const brVal = '[' + [br_off1,br_len1,br_off2,br_len2].join(' ') + ']'.padEnd(BR_TEMPLATE.length, ' ');
pdfBuf.write(brVal, brIdx + '/ByteRange '.length, BR_TEMPLATE.length, 'ascii');

// 写出
fs.writeFileSync('test-signed.pdf', pdfBuf);
console.log('\n[DONE] 测试签名 PDF: test-signed.pdf (' + pdfBuf.length + ' bytes)');
console.log('请用 WPS/Adobe Reader 打开验证');
