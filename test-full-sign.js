// 完整端到端测试：模拟 demo.html 中的签名流程
const crypto = require('crypto');
const fs = require('fs');
const { PDFDocument } = require('pdf-lib');

// ========== 从 demo.html 复制的 DER 编码工具（完全一致）==========
function derLen(len) {
  if (len < 128) return new Uint8Array([len]);
  var tmp = []; var v = len;
  while (v > 0) { tmp.unshift(v & 0xff); v >>>= 8; }
  return new Uint8Array([0x80 | tmp.length, ...tmp]);
}
function _derTag(tag, content) {
  var le = derLen(content.length);
  var out = new Uint8Array(1 + le.length + content.length);
  out[0] = tag; out.set(le, 1); out.set(content, 1 + le.length);
  return out;
}
function _toBytes(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (Array.isArray(data)) return new Uint8Array(data);
  throw new Error('unsupported');
}
function _concat(a, b) { var c = new Uint8Array(a.length + b.length); c.set(a,0); c.set(b,a.length); return c; }
function derOID(oid) {
  var parts = oid.split('.').map(Number);
  var out = [40 * parts[0] + parts[1]];
  for (var i = 2; i < parts.length; i++) {
    var v = parts[i]; var enc = [];
    enc.unshift(v & 0x7f); v >>= 7;
    while (v > 0) { enc.unshift((v & 0x7f) | 0x80); v >>= 7; }
    out.push(...enc);
  }
  return _derTag(0x06, new Uint8Array(out));
}
function derInt(val) {
  if (val === 0) return new Uint8Array([0x02, 0x01, 0x00]);
  var tmp = []; var v = BigInt(val);
  while (v > 0n) { tmp.unshift(Number(v & 0xffn)); v >>= 8n; }
  if (tmp[0] & 0x80) tmp.unshift(0x00);
  return _derTag(0x02, new Uint8Array(tmp));
}
function derIntBytes(bytes) {
  var arr = new Uint8Array(bytes);
  if (arr[0] & 0x80) { var n = new Uint8Array(arr.length+1); n[0]=0; n.set(arr,1); arr=n; }
  return _derTag(0x02, arr);
}
function derOctetStr(data) { return _derTag(0x04, _toBytes(data)); }
function derBitStr(data) {
  var b = _toBytes(data);
  var out = new Uint8Array(b.length+1); out[0]=0; out.set(b,1);
  return _derTag(0x03, out);
}
function derUTCTime(date) {
  var d = date || new Date();
  var s = d.getUTCFullYear().toString().slice(-2) +
    ('0'+(d.getUTCMonth()+1)).slice(-2) + ('0'+d.getUTCDate()).slice(-2) +
    ('0'+d.getUTCHours()).slice(-2) + ('0'+d.getUTCMinutes()).slice(-2) +
    ('0'+d.getUTCSeconds()).slice(-2) + 'Z';
  return _derTag(0x17, new TextEncoder().encode(s));
}
function derNull() { return new Uint8Array([0x05, 0x00]); }
function derSeq(children) {
  var total = new Uint8Array(0);
  for (var i=0;i<children.length;i++) total=_concat(total,_toBytes(children[i]));
  return _derTag(0x30, total);
}
function derSet(children) {
  var total = new Uint8Array(0);
  for (var i=0;i<children.length;i++) total=_concat(total,_toBytes(children[i]));
  return _derTag(0x31, total);
}
function derExplicit(tagNum, content) {
  return _derTag(0xa0|tagNum, _toBytes(content));
}
function _derBoolean(val) { return new Uint8Array([0x01, 0x01, val?0xff:0x00]); }
function _printableStr(s) { return _derTag(0x13, new TextEncoder().encode(s)); }

function strToBytes(str) {
  var bytes = new Uint8Array(str.length);
  for (var i=0;i<str.length;i++) bytes[i]=str.charCodeAt(i)&0xff;
  return bytes;
}
function bytesToStr(bytes) {
  var chunks=[], CHUNK=65536;
  for (var i=0;i<bytes.length;i+=CHUNK)
    chunks.push(String.fromCharCode.apply(null,bytes.subarray(i,Math.min(i+CHUNK,bytes.length))));
  return chunks.join('');
}

// ========== X.509 / CMS 函数（与 demo.html 一致）==========
async function generateSelfSignedCert() {
  var OID = {
    rsaEncryption:'1.2.840.113549.1.1.1', sha256WithRSA:'1.2.840.113549.1.1.11',
    sha256:'2.16.840.1.101.3.4.2.1', country:'2.5.4.6', org:'2.5.4.10', cn:'2.5.4.3',
    pkcs7SignedData:'1.2.840.113549.1.7.2', pkcs7Data:'1.2.840.113549.1.7.1',
    contentType:'1.2.840.113549.1.9.3', messageDigest:'1.2.840.113549.1.9.4',
    signingTime:'1.2.840.113549.1.9.5',
    basicConstraints:'2.5.29.19', keyUsage:'2.5.29.15', subjectKeyIdentifier:'2.5.29.14'
  };

  // Node.js crypto: generate RSA key pair
  var keyPair = await new Promise((resolve,reject) => {
    crypto.generateKeyPair('rsa', {modulusLength:2048,publicExponent:65537,
      hashAlgorithm:'sha256'}, (err,pk,sk)=>{
      if(err) reject(err);
      else resolve({publicKey:pk, privateKey:sk});
    });
  });
  
  var spki = await new Promise((resolve,reject)=>{
    keyPair.publicKey.export({type:'spki',format:'der'},(err,buf)=>err?reject(buf):resolve(buf));
  });

  var skiHash = crypto.createHash('sha1').update(spki).digest();
  var serial = crypto.randomBytes(8);

  var now = new Date();
  var notAfter = new Date(now.getTime()+365*24*3600*1000);

  var dn = derSeq([
    derSet([derSeq([derOID(OID.country),_printableStr('CN')])]),
    derSet([derSeq([derOID(OID.org),_printableStr('DianjuReader-RS')])]),
    derSet([derSeq([derOID(OID.cn),_printableStr('Dianju Demo CA')])])
  ]);

  var extSKI = derSeq([derOID(OID.subjectKeyIdentifier), derOctetStr(new Uint8Array(skiHash))]);
  var extKU = derSeq([derOID(OID.keyUsage), _derBoolean(true), derOctetStr(new Uint8Array([0x03,0x02,0x07,0x80]))]);
  var extBC = derSeq([derOID(OID.basicConstraints), _derBoolean(true), derOctetStr(new Uint8Array([0x30,0x00]))]);
  var extensions = derExplicit(3, derSet([extSKI,extKU,extBC]));

  var tbsCert = derSeq([
    derExplicit(0,derInt(2)), derIntBytes(serial),
    derSeq([derOID(OID.sha256WithRSA),derNull()]), dn,
    derSeq([derUTCTime(now),derUTCTime(notAfter)]), dn, new Uint8Array(spki), extensions
  ]);

  var sigBuf = await new Promise((resolve,reject)=>{
    crypto.sign(null, Buffer.from(tbsCert), keyPair.privateKey, (err,sig)=>err?reject(err):resolve(sig));
  });
  var cert = derSeq([tbsCert, derSeq([derOID(OID.sha256WithRSA),derNull()]), derBitStr(new Uint8Array(sigBuf))]);
  console.log('[OK] 证书生成: ' + cert.length + ' bytes');

  // 验证证书可解析
  try {
    const x509 = new crypto.X509Certificate(Buffer.from(cert));
    console.log('     Subject:', x509.subject);
    console.log('     KeyUsage:', JSON.stringify(x509.keyUsage));
    console.log('     CA:', x509.ca);
  } catch(e) { console.error('[FAIL] 证书解析失败:', e.message); }

  return {cert, privateKey:keyPair.privateKey, oidMap:OID, serial};
}

function _implicitTag0(setBytes) {
  var out = new Uint8Array(setBytes.length); out.set(setBytes); out[0]=0xa0;
  return out;
}

async function createCMSSignature(certBytes, key, msgHash, oidMap) {
  var attrCT = derSeq([derOID(oidMap.contentType), derSet([derOID(oidMap.pkcs7Data)])]);
  var attrMD = derSeq([derOID(oidMap.messageDigest), derSet([derOctetStr(msgHash)])]);
  var attrST = derSeq([derOID(oidMap.signingTime), derSet([derUTCTime(new Date()))]);

  var signedAttrsForSign = derSet([attrCT,attrMD,attrST]); // tag=0x31

  var sigValueBuf = await new Promise((resolve,reject)=>{
    crypto.sign(null, Buffer.from(signedAttrsForSign), key, (err,sig)=>err?reject(err):resolve(sig));
  });
  var sigValue = new Uint8Array(sigValueBuf);

  var signedAttrsImplicit = _implicitTag0(signedAttrsForSign);

  var issuerDN = derSeq([
    derSet([derSeq([derOID('2.5.4.6'),_printableStr('CN')])]),
    derSet([derSeq([derOID('2.5.4.10'),_printableStr('DianjuReader-RS')])]),
    derSet([derSeq([derOID('2.5.4.3'),_printableStr('Dianju Demo CA')])])
  ]);

  var signerInfo = derSeq([
    derInt(1),
    derSeq([issuerDN,derIntBytes(crypto.randomBytes(8))]),
    derSeq([derOID('2.16.840.1.101.3.4.2.1'),derNull()]),
    signedAttrsImplicit,
    derSeq([derOID('1.2.840.113549.1.1.11'),derNull()]),
    derOctetStr(sigValue)
  ]);
  var signedData = derSeq([
    derInt(1),
    derSet([derSeq([derOID('2.16.840.1.101.3.4.2.1'),derNull()])]),
    derSeq([derOID('1.2.840.113549.1.7.1')]),
    derExplicit(0,derSet([certBytes])),
    derSet([signerInfo])
  ]);
  var cms = derSeq([derOID('1.2.840.113549.1.7.2'),derExplicit(0,signedData)]);
  console.log('[OK] CMS 签名构建: ' + cms.length + ' bytes');
  console.log('     首字节: 0x' + cms[0].toString(16) + ' (应为30=SEQUENCE)');
  return cms;
}

// ========== parsePDFStructure (增强版) ==========
function parsePDFStructure(bytes) {
  var tailLen = Math.min(bytes.length,262144);
  var tail = bytesToStr(bytes.slice(-tailLen));

  var rootObjNum=null, size=0, lastStartxref=0;
  var lastTrailerIdx = tail.lastIndexOf('trailer');
  if (lastTrailerIdx >= 0) {
    var trailerText = tail.slice(lastTrailerIdx);
    var rootMatch = trailerText.match(/\/Root\s+(\d+)\s+(\d+)\s+R/);
    var sizeMatch = trailerText.match(/\/Size\s+(\d+)/);
    if (rootMatch) rootObjNum = parseInt(rootMatch[1]);
    if (sizeMatch) size = parseInt(sizeMatch[1]);
    var sxMatches = tail.match(/startxref\s+(\d+)/g);
    if (sxMatches && sxMatches.length>0) {
      var m = sxMatches[sxMatches.length-1].match(/(\d+)$/);
      if(m) lastStartxref=parseInt(m[1]);
    }
  }
  if (!rootObjNum) {
    var fullText = bytesToStr(bytes);
    var rm = fullText.match(/\/Root\s+(\d+)\s+(\d+)\s+R/);
    if(rm) rootObjNum=parseInt(rm[1]);
  }
  if (!size || size<rootObjNum+10) size=rootObjNum+100;

  console.log('[INFO] PDF解析: root='+rootObjNum+', size='+size+', xref='+lastStartxref);
  return {rootObjNum,size,lastStartxref};
}

// ========== 主流程 ==========
async function main() {
  console.log('=== Step 1: 用 pdf-lib 创建带印章的 PDF ===');
  const doc = await PDFDocument.create();
  const page = doc.addPage([595,842]);
  
  // 创建一个简单的红色圆形印章图片
  const pngCanvas = require('canvas');
  let sealImg;
  try {
    const canvas = createCanvas(200,200);
    const ctx = canvas.getContext('2d');
    ctx.strokeStyle='#c00'; ctx.lineWidth=4;
    ctx.beginPath();ctx.arc(100,100,90,0,2*Math.PI);ctx.stroke();
    ctx.fillStyle='#c00';
    ctx.font='bold 24px serif'; ctx.textAlign='center';
    ctx.fillText('测试印章',100,105);
    const pngBuf = canvas.toBuffer('image/png');
    sealImg = await doc.embedPng(pngBuf);
    console.log('     印章 PNG 嵌入成功: ' + pngBuf.length + ' bytes');
  } catch(e) {
    // 如果没有 canvas 库，用简单方式创建 PNG
    console.log('     无 canvas 库，使用纯色矩形替代印章');
    const w=200,h=80;
    const rawData=[];
    // 最小 PNG (1x1 red pixel)
    const minPng = [0x89,'P','N','G',0xd,0xa,1a,0xa,0,0,0,0xd,0x49,0x48,0x44,0x52,
      0,0,0,1,0,0,0,1,8,2,0,0,0,0x90,0x77,0x53,0xde,0,0,0,0xc,0x49,0x44,
      0x41,0x54,0x08,0xd7,0x63,0xf8,0xcf,0xc0,0,0,0,1,0,1,0x1,0x18,0x18,
      0xd8,0x0e,0xfc,0,0,0,0,0,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82];
    sealImg = await doc.embedPng(Buffer.from(minPng));
  }

  page.drawImage(sealImg,{x:200,y:400,width:150,height:60});

  var pdfBytes = new Uint8Array(await doc.save());
  console.log('     pdf-lib 输出: ' + pdfBytes.length + ' bytes');

  // 检查 pdf-lib 输出格式
  var pdfText = bytesToStr(pdfBytes);
  console.log('     包含 "trailer": ' + pdfText.includes('trailer'));
  console.log('     包含 "startxref": ' + pdfText.includes('startxref'));
  console.log('     包含 "%%EOF": ' + pdfText.includes('%%EOF'));

  console.log('\n=== Step 2: 解析 PDF 结构 ===');
  var info = parsePDFStructure(pdfBytes);
  if (!info.rootObjNum) {
    console.error('[FAIL] 无法解析 PDF 结构!');
    // 打印尾部用于诊断
    console.error(pdfText.slice(-500));
    process.exit(1);
  }

  console.log('\n=== Step 3: 执行数字签名注入 ===');

  // ===== 模拟 signPDFWithCert 的核心逻辑 =====
  var startObjNum = info.size;
  if(startObjNum < 1) startObjNum = 100;

  var PLACEHOLDER_SIZE = 8192;
  var PLACEHOLDER_HEX_LEN = PLACEHOLDER_SIZE * 2;
  var BR_TEMPLATE = '[0000000000 0000000000 0000000000 0000000000]';

  var sigObjNum=startObjNum, acroFormNum=startObjNum+1, apFormBase=startObjNum+2;
  var widgetBase=startObjNum+3, fieldBase=startObjNum+4;

  var signTime = new Date().toISOString().replace(/[-:]/g,'').split('.')[0]+"+08'00'";
  var validSeals=[{pageObjNum:page.ref?page.ref.objectNumber:null,x:200,pdfY:382,w:150,h:60}];

  if(!validSeals[0].pageObjNum){
    // 提取页面对象编号
    var kidsMatch=pdfText.match(/\/Kids\s*\[([^\]]*)\]/);
    if(kidsMatch){
      var refs=kidsMatch[1].match(/(\d+)\s+\d+\s+R/g);
      if(refs&&refs.length>0){
        var m=refs[0].match(/^(\d+)/);
        if(m) validSeals[0].pageObjNum=parseInt(m[1]);
      }
    }
    console.log('     页面对象编号: '+validSeals[0].pageObjNum);
  }

  // AP 外观流
  var apContent = 'q\nBT\n/F1 12 Tf\n0 10 Td\n(Signed by DianjuReader-RS) Tj\nET\nQ';
  var apStreamStr = apFormBase+' 0 obj\n<< /Type /XObject /Subtype /Form /BBox [0 0 200 20] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Length '+apContent.length+' >>\nstream\n'+apContent+'\nendstream\nendobj\n';

  // Sig 字典
  var sigStr = sigObjNum+' 0 obj\n<<\n/Type /Sig\n/Filter /Adobe.PPKLite\n/SubFilter /adbe.pkcs7.detached\n/ByteRange '+BR_TEMPLATE+'\n/Contents <'+'0'.repeat(PLACEHOLDER_HEX_LEN)+'>\n/M (D:'+signTime+')\n/Name (DianjuReader-RS)\n/Reason (Digital Signature)\n>>\nendobj\n';

  // Widget
  var rect = '200 382 350 442';
  var widgetStr = widgetBase+' 0 obj\n<<\n/Type /Annot\n/Subtype /Widget\n/FT /Sig\n/Rect ['+rect+']\n/F 132\n/P '+validSeals[0].pageObjNum+' 0 R\n/V '+sigObjNum+' 0 R\n/T (Sig0)\n/AP << /N '+apFormBase+' 0 R >>\n/DA (/Helvetica 12 Tf 0 g)\n>>\nendobj\n';

  // Field
  var fieldStr = fieldBase+' 0 obj\n<<\n/FT /Sig\n/T (Sig0)\n/V '+sigObjNum+' 0 R\n/Kids ['+widgetBase+' 0 R]\n>>\nendobj\n';

  // AcroForm
  var acroFormStr = acroFormNum+' 0 obj\n<<\n/Fields ['+fieldBase+' 0 R]\n/SigFlags 3\n>>\nendobj\n';

  // 组装新增对象字符串
  var appendStr = apStreamStr + sigStr + widgetStr + fieldStr + acroFormStr;

  // 修改 Catalog 注入 AcroForm
  var origText = bytesToStr(pdfBytes);
  var rootObjNum = info.rootObjNum;
  var catPattern = rootObjNum+' 0 obj';
  var catIdx = origText.indexOf(catPattern);
  var newCatalogStr='';
  if(catIdx>=0){
    var dictStart=origText.indexOf('<<',catIdx+catPattern.length);
    if(dictStart>=0){
      var depth=0,end=dictStart+2;
      while(end<origText.length){
        if(origText[end]==='<'&&origText[end+1]==='<'){depth++;end+=2;}
        else if(origText[end]===>'>'&&origText[end+1]==='>'){if(depth===0)break;depth--;end+=2;}
        else{end++;}
      }
      var catDict=origText.slice(dictStart,end+2);
      if(catDict.indexOf('/AcroForm')<0){
        catDict=catDict.slice(0,-2)+'/AcroForm '+acroFormNum+' 0 R\n>>';
      } else {
        catDict=catDict.replace(/\/AcroForm\s+\d+\s+\d+\s+R/,'/AcroForm '+acroFormNum+' 0 R');
      }
      newCatalogStr=rootObjNum+' 0 obj\n'+catDict+'\nendobj\n';
      console.log('     Catalog 已修改: 添加 /AcroForm -> '+acroFormNum);
    }
  }
  if(!newCatalogStr){
    console.error('[FAIL] 无法找到 Catalog 对象 '+rootObjNum);
    process.exit(1);
  }

  // 修改 Page 注入 Annots
  var pgKey=validSeals[0].pageObjNum;
  var ppattern=pgKey+' 0 obj';
  var pidx=origText.indexOf(ppattern);
  if(pidx>=0){
    var pdictStart=origText.indexOf('<<',pidx+ppattern.length);
    if(pdictStart>=0){
      var pd=0,pdictEnd=pdictStart+2;
      while(pdictEnd<origText.length){
        if(origText[pdictEnd]==='<'&&origText[pdictEnd+1]==='<'){pd++;pdictEnd+=2;}
        else if(origText[pdictEnd]===>'>'&&origText[pdictEnd+1]===>'){if(pd===0)break;pd--;pdictEnd+=2;}
        else{pdictEnd++;}
      }
      var pageDict=origText.slice(pdictStart,pdictEnd+2);
      var amatch=pageDict.match(/\/Annots\s*\[([^\]]*)\]/);
      var wrefs=widgetBase+' 0 R';
      if(amatch){
        pageDict=pageDict.replace(amatch[0],'/Annots ['+amatch[1].trim()+' '+wrefs+']');
      } else {
        pageDict=pageDict.slice(0,-2)+'/Annots ['+wrefs+']\n>>';
      }
      newCatalogStr += pgKey+' 0 obj\n'+pageDict+'\nendobj\n';
      console.log('     Page 已修改: 添加 /Annots -> Widget '+widgetBase);
    }
  }

  // 拼装
  appendStr += newCatalogStr;
  var baseOffset=pdfBytes.length;
  var partialBytes=_concat(pdfBytes,strToBytes(appendStr));
  var partialStr=bytesToStr(partialBytes);

  // 定位占位符
  var brIdx=partialStr.indexOf('/ByteRange '+BR_TEMPLATE);
  if(brIdx<0){console.error('[FAIL] 找不到 ByteRange 占位符');process.exit(1);}
  var brValStart=brIdx+'/ByteRange '.length;

  var contentsPattern='/Contents <'+'0'.repeat(PLACEHOLDER_HEX_LEN)+'>';
  var contentsIdx=partialStr.indexOf(contentsPattern);
  if(contentsIdx<0){console.error('[FAIL] 找不到 Contents 占位符');process.exit(1);}

  var lt_pos=partialStr.indexOf('<',contentsIdx);
  var gt_pos=partialStr.indexOf('>',lt_pos+1);
  console.log('     Contents < @ byte '+lt_pos+', > @ byte '+gt_pos);

  // 构建增量 xref + trailer
  var incrOffsets={};
  var oregex=/(\d+)\s+0\s+obj/g;
  var om;
  while((om=oregex.exec(appendStr))!==null){
    incrOffsets[parseInt(om[1])]=baseOffset+strToBytes(appendStr.slice(0,om.index)).length;
  }

  var sortedEntries=[];
  for(var kk in incrOffsets) sortedEntries.push({num:parseInt(kk),off:incrOffsets[kk]});
  sortedEntries.sort(function(a,b){return a.num-b.num;});

  var xrefBody='';
  var segStart=sortedEntries[0].num, prevNum=segStart;
  var segEntries=[('0000000000'+sortedEntries[0].off).slice(-10)];
  for(var ei=1;ei<=sortedEntries.length;ei++){
    if(ei<sortedEntries.length&&sortedEntries[ei].num===prevNum+1){
      segEntries.push(('0000000000'+sortedEntries[ei].off).slice(-10));
      prevNum=sortedEntries[ei].num;
    } else {
      xrefBody+=segStart+' '+segEntries.length+'\n';
      for(var se=0;se<segEntries.length;se++) xrefBody+=segEntries[se]+' 00000 n \n';
      if(ei<sortedEntries.length){
        segStart=sortedEntries[ei].num;prevNum=segStart;
        segEntries=[('0000000000'+sortedEntries[ei].off).slice(-10)];
        prevNum=sortedEntries[ei].num;
      }
    }
  }

  var newSize=startObjNum+6; // sig+acroform+ap+widget+field+catalog/page
  var xrefOffset=partialBytes.length+1;
  var trailerStr='trailer\n<<\n/Size '+newSize+'\n/Root '+rootObjNum+' 0 R\n/Prev '+info.lastStartxref+'\n>>\n';

  var xrefTail='\nxref\n'+xrefBody+trailerStr+'startxref\n'+xrefOffset+'\n%%EOF\n';
  var xrefTailBytes=strToBytes(xrefTail);
  var totalLength=partialBytes.length+xrefTailBytes.length;

  // ByteRange
  var br_off1=0,br_len1=lt_pos+1,br_off2=gt_pos+1,br_len2=totalLength-br_off2;
  console.log('     ByteRange: ['+[br_off1,br_len1,br_off2,br_len2].join(' ')+']');

  // 验证边界
  var verifyFinal=_concat(partialBytes,xrefTailBytes);
  console.log('     边界<: '+String.fromCharCode(verifyFinal[br_len1-1])+' (应为<)');
  console.log('     边界>: '+String.fromCharCode(verifyFinal[br_off2-1])+') (应为>)');

  // 计算文档哈希
  var seg1=verifyFinal.slice(br_off1,br_off1+br_len1);
  var seg2=verifyFinal.slice(br_off2,br_off2+br_len2);
  var hashInput=_concat(seg1,seg2);
  var msgHash=new Uint8Array(await crypto.subtle.digest('SHA-256',hashInput));
  console.log('     SHA-256: '+Array.from(msgHash.slice(0,8)).map(function(b){return b.toString(16).padStart(2,'0')}).join(''));

  // 生成证书和CMS签名
  console.log('\n=== Step 4: 生成证书和 CMS 签名 ===');
  var certResult=await generateSelfSignedCert();

  var cmsBytes=await createCMSSignature(certResult.cert,certResult.privateKey,msgHash,certResult.oidMap);

  if(cmsBytes.length>PLACEHOLDER_SIZE){
    console.error('[FAIL] CMS 超出占位符! 需要 '+cmsBytes.length+' > '+PLACEHOLDER_SIZE);
    process.exit(1);
  }

  // 注入 CMS hex
  var cmsHex='';
  for(var ci=0;ci<cmsBytes.length;ci++) cmsHex+=('0'+cmsBytes[ci].toString(16)).slice(-2);
  while(cmsHex.length<PLACEHOLDER_HEX_LEN) cmsHex+='0';
  var hexDataStart=lt_pos+1;
  var cmsHexEnc=new TextEncoder().encode(cmsHex);
  for(var hi=0;hi<PLACEHOLDER_HEX_LEN;hi++) verifyFinal[hexDataStart+hi]=cmsHexEnc[hi];

  // 注入 ByteRange
  var brNewVal='['+[br_off1,br_len1,br_off2,br_len2].join(' ')+']';
  while(brNewVal.length<BR_TEMPLATE.length) brNewVal+=' ';
  var brNewEnc=new TextEncoder().encode(brNewVal);
  for(var bi=0;bi<brNewEnc.length;bi++) verifyFinal[brValStart+bi]=brNewEnc[bi];

  // 最终验证
  console.log('\n=== Step 5: 最终验证 ===');
  console.log('     文件大小: '+verifyFinal.length+' bytes');
  console.log('     CMS首字节: 0x'+verifyFinal[hexDataStart].toString(16)+(verifyFinal[hexDataStart]===0x30?' OK':' FAIL'));
  
  // 重算哈希验证
  var rSeg1=verifyFinal.slice(br_off1,br_off1+br_len1);
  var rSeg2=verifyFinal.slice(br_off2,br_off2+br_len2);
  var reHash=new Uint8Array(await crypto.subtle.digest('SHA-256',_concat(rSeg1,rSeg2)));
  var hashOk=true;
  for(var hi2=0;hi2<msgHash.length;hi2++){if(reHash[hi2]!==msgHash[hi2]){hashOk=false;break;}}
  console.log('     ByteRange哈希重验: '+(hashOk?'PASS':'FAIL'));

  var finalTail=bytesToStr(verifyFinal.slice(-300));
  console.log('     尾部有 startxref: '+finalTail.includes('startxref'));
  console.log('     尾部有 %%EOF: '+finalTail.includes('%%EOF'));
  console.log('     尾部有 trailer: '+finalTail.includes('trailer'));

  // 写出文件
  fs.writeFileSync('test-signed-output.pdf',Buffer.from(verifyFinal));
  console.log('\n[DONE] 测试签名PDF已写出: test-signed-output.pdf ('+verifyFinal.length+' bytes)');
  console.log('请用 WPS 或 Adobe Reader 打开此文件验证签名!');
}

// 创建最小 Canvas (如果需要)
function createCanvas(w,h){
  return {getContext:function(){return{
    strokeStyle:'',lineWidth:0,beginPath:function(){},arc:function(){},stroke:function(){},
    fillStyle:'',font:'',textAlign:'',fillText:function(){},toBuffer:function(type){return Buffer.from([]);}
  };}}
}

main().catch(function(e){
  console.error('\n[FATAL]',e.message,e.stack);
  process.exit(1);
});
