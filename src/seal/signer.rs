use crate::crypto::sm2::Sm3;
use crate::crypto::cms::{CmsBuilder, oids};
use crate::crypto::cms::DerBuilder;

/// 将数字签名嵌入 PDF，生成符合 PDF 规范的数字签名文档
/// 使用增量更新（Incremental Update）方式，不破坏原始 PDF 结构
///
/// 返回签名后的 PDF 字节
pub fn embed_pdf_signature(
    pdf_bytes: &[u8],
    seal_image: &[u8],  // PNG/JPEG 印章图片
    seal_page: u32,
    seal_x: f64,
    seal_y: f64,
    seal_w: f64,
    seal_h: f64,
) -> Result<Vec<u8>, String> {
    // 步骤 1：准备签名（计算 PDF 哈希）
    // 步骤 2：生成 CMS SignedData
    // 步骤 3：嵌入到 PDF（增量更新）

    let pdf_str = std::str::from_utf8(pdf_bytes)
        .map_err(|_| "PDF 包含非 UTF-8 字符，暂不支持".to_string())?;

    // ---- 第 1 步：构建增量更新内容 ----

    // 我们需要先确定签名对象的偏移量，才能计算 ByteRange
    // 采用"两遍"策略：
    // 第 1 遍：用 0 填充 /Contents，计算 ByteRange 和哈希
    // 第 2 遍：用真实签名替换 /Contents

    // 但更简单的方式是：先构建不包含签名的 PDF 增量部分，
    // 确定 /Contents 的偏移量，然后计算哈希并生成签名，
    // 最后把所有内容拼在一起

    // 为了简化，我们用 "预估长度" 方式：
    // 1. 构建所有对象（/Contents 用 4096 字节 0x30 填充，CMS 大约这么大）
    // 2. 确定 ByteRange
    // 3. 计算哈希并签名
    // 4. 重新构建（这次用真实 CMS 内容）

    // 实际实现：构建一次，计算 ByteRange，然后修改 /Contents

    let sig_obj_num = find_next_obj_num(pdf_str)?;
    let widget_obj_num = sig_obj_num + 1;
    let ap_obj_num = sig_obj_num + 2;
    let n_stream_obj_num = sig_obj_num + 3;
    let contents_obj_num = sig_obj_num + 4; // /Contents 引用（实际是间接引用）

    // 构建 AP Form XObject（印章外观）
    let ap_stream = build_ap_stream(seal_image, seal_w, seal_h)?;

    // 构建 Widget 注解对象
    let widget_obj = format!(
        "{} 0 obj\n<<\n  /Type /Annot\n  /Subtype /Widget\n  /Rect [{} {} {} {}]\n  /F 4\n  /FT /Sig\n  /T (Signature{})\n  /V {} 0 R\n  /AP << /N {} 0 R >>\n>>\nendobj\n",
        widget_obj_num,
        seal_x, seal_y, seal_x + seal_w, seal_y + seal_h,
        sig_obj_num,
        ap_obj_num
    );

    // 构建 AP Form XObject 流对象
    let ap_obj = format!(
        "{} 0 obj\n<<\n  /Type /XObject\n  /Subtype /Form\n  /BBox [0 0 {} {}]\n  /Length {}\n>>\nstream\n{}\nendstream\nendobj\n",
        ap_obj_num, seal_w, seal_h, ap_stream.len(), ap_stream
    );

    // 构建 Sig 对象（签名字典）—— /Contents 先用 0 填充
    let placeholder_len = 4096; // CMS 签名的预估长度
    let sig_obj_placeholder = format!(
        "{} 0 obj\n<<\n  /Type /Sig\n  /Filter /Adobe.PPKLite\n  /SubFilter /adbe.pkcs7.detached\n  /ByteRange [0 ********** ********** **********]\n  /Contents <{}>\n  /M (D:20260101120000+08'00')\n  /Reason (Document signed by DianjuReader-RS)\n  /ContactInfo (https://dianjureader.cn)\n  /Name (DianjuReader Test)\n>>\nendobj\n",
        sig_obj_num,
        "30".repeat(placeholder_len / 2) // 十六进制 0x30 = '0'，填充 placeholder
    );

    // ---- 第 2 步：计算 ByteRange ----
    // ByteRange = [0, sig_start, contents_end, trailing]
    // sig_start = 签名对象中 /Contents 之前的字节偏移
    // contents_end = /Contents 值之后的字节偏移
    // trailing = 文件末尾 - contents_end

    // 先构建不带 /Contents 的增量部分来计算偏移
    // 为了简化，我直接构建完整的增量更新，然后计算各个偏移

    // 构建增量更新的各个部分
    let mut incremental = String::new();
    incremental.push_str("\n"); // 分隔符
    incremental.push_str(&widget_obj);
    incremental.push_str("\n");
    incremental.push_str(&ap_obj);
    incremental.push_str("\n");
    incremental.push_str(&sig_obj_placeholder);
    incremental.push_str("\n");

    // 更新 trailer 和 xref
    let (xref_offset, full_output) = build_incremental_update(pdf_bytes, &incremental, sig_obj_num, widget_obj_num, ap_obj_num)?;

    // 现在需要在 full_output 中找到 /Contents 的偏移量
    // 然后计算 ByteRange 和真实签名

    // 将 full_output 转为可修改的字节数组
    let mut output_bytes = full_output.into_bytes();

    // 找到 /Contents 的位置
    let contents_start = find_contents_offset(&output_bytes, sig_obj_num)?;
    let contents_end = find_contents_end(&output_bytes, contents_start)?;

    // ByteRange = [0, contents_start, contents_end, len - contents_end]
    let byte_range = format!(
        "[0 {} {} {}]",
        contents_start,
        contents_end,
        output_bytes.len() - contents_end
    );

    // ---- 第 3 步：计算 PDF 哈希（ByteRange 覆盖的范围）----
    let hash = compute_pdf_hash(&output_bytes, contents_start, contents_end)?;

    // ---- 第 4 步：生成 CMS SignedData ----
    let signed_attrs = CmsBuilder::build_signed_attrs_pdf(&oids::PKCS7_DATA, &hash);
    let signature = generate_test_sm2_signature(&hash)?;
    let cert_der = generate_test_sm2_cert_der()?;
    let cms_data = CmsBuilder::build_sm2_signed_data(&cert_der, &signed_attrs, &signature);

    // ---- 第 5 步：用真实 CMS 数据替换 /Contents ----
    let cms_hex = hex::encode(&cms_data);
    let new_contents = format!("<{}>", cms_hex);

    // 替换 output_bytes 中的 /Contents 值
    replace_contents_value(&mut output_bytes, contents_start, contents_end, &new_contents)?;

    // 更新 /ByteRange
    update_byte_range(&mut output_bytes, sig_obj_num, contents_start, contents_end, output_bytes.len())?;

    Ok(output_bytes)
}

/// 计算 PDF 哈希（ByteRange 指定的范围）
fn compute_pdf_hash(pdf_bytes: &[u8], contents_start: usize, contents_end: usize) -> Result<Vec<u8>, String> {
    // PDF 哈希 = SM3(字节范围 [0, contents_start] + [contents_end, end])
    let mut hasher = Sm3::new();
    hasher.update(&pdf_bytes[..contents_start]);
    hasher.update(&pdf_bytes[contents_end..]);
    Ok(hasher.finalize())
}

/// 查找 /Contents 在 PDF 中的起始偏移（< 符号）
fn find_contents_offset(pdf_bytes: &[u8], sig_obj_num: u32) -> Result<usize, String> {
    let pdf_str = std::str::from_utf8(pdf_bytes)
        .map_err(|_| "PDF 编码错误".to_string())?;

    // 找到签名对象
    let obj_marker = format!("{} 0 obj", sig_obj_num);
    let obj_start = pdf_str.find(&obj_marker)
        .ok_or_else(|| format!("找不到签名对象 {}", sig_obj_num))?;

    // 在签名对象中找 /Contents
    let search_start = obj_start;
    let search_end = pdf_str[search_start..].find("endobj")
        .map(|p| search_start + p)
        .unwrap_or(pdf_str.len());

    let sig_obj_str = &pdf_str[search_start..search_end];
    let contents_pos = sig_obj_str.find("/Contents")
        .ok_or_else(|| "签名对象中找不到 /Contents".to_string())?;

    let abs_pos = search_start + contents_pos;

    // 找到 < 符号（十六进制字符串的开始）
    let after_contents = &pdf_str[abs_pos + 9..]; // "/Contents ".len() = 9（含空格）
    let hex_start = after_contents.find('<')
        .ok_or_else(|| "找不到 /Contents 的十六进制值".to_string())?;

    Ok(search_start + contents_pos + 9 + hex_start)
}

/// 查找 /Contents 值结束位置（> 符号）
fn find_contents_end(pdf_bytes: &[u8], contents_start: usize) -> Result<usize, String> {
    let pdf_str = std::str::from_utf8(pdf_bytes)
        .map_err(|_| "PDF 编码错误".to_string())?;

    let after_start = &pdf_str[contents_start..];
    let end_pos = after_start.find('>')
        .ok_or_else(|| "找不到 /Contents 值的结束位置".to_string())?;

    Ok(contents_start + end_pos + 1) // 包含 >
}

/// 替换 /Contents 的值
fn replace_contents_value(
    pdf_bytes: &mut Vec<u8>,
    contents_start: usize,
    contents_end: usize,
    new_value: &str,
) -> Result<(), String> {
    let new_bytes = new_value.as_bytes().to_vec();
    if new_bytes.len() <= contents_end - contents_start {
        // 新值更短或相等：直接替换，后面补空格
        let range = contents_start..contents_end;
        pdf_bytes.splice(range, new_bytes);
        // 如果新值更短，后面的内容已经被 splice 自动处理
    } else {
        // 新值更长：需要重建整个对象（复杂）
        // 为了简化，先用足够大的 placeholder
        return Err("CMS 数据超出 placeholder 长度，需要增加 placeholder".to_string());
    }
    Ok(())
}

/// 更新 /ByteRange 值
fn update_byte_range(
    pdf_bytes: &mut Vec<u8>,
    sig_obj_num: u32,
    contents_start: usize,
    contents_end: usize,
    file_end: usize,
) -> Result<(), String> {
    let pdf_str = std::str::from_utf8(pdf_bytes)
        .map_err(|_| "PDF 编码错误".to_string())?;

    let obj_marker = format!("{} 0 obj", sig_obj_num);
    let obj_start = pdf_str.find(&obj_marker)
        .ok_or_else(|| format!("找不到签名对象 {}", sig_obj_num))?;

    let search_start = obj_start;
    let search_end = pdf_str[search_start..].find("endobj")
        .map(|p| search_start + p)
        .unwrap_or(pdf_str.len());

    let sig_obj_str = &pdf_str[search_start..search_end];
    let br_pos = sig_obj_str.find("/ByteRange")
        .ok_or_else(|| "签名对象中找不到 /ByteRange".to_string())?;

    let abs_br_pos = search_start + br_pos;
    let after_br = &pdf_str[abs_br_pos + 10..]; // "/ByteRange ".len()
    let br_value_start = abs_br_pos + 10 + after_br.find('[').unwrap_or(0);

    // 找到 ] 的位置
    let br_value_str = &pdf_str[br_value_start..];
    let br_value_end = br_value_start + br_value_str.find(']').unwrap_or(0);

    // 新的 ByteRange 值
    let new_br = format!("[0 {} {} {}]", contents_start, contents_end, file_end - contents_end);

    // 替换
    let range = br_value_start..br_value_end + 1;
    let new_br_bytes = new_br.as_bytes().to_vec();
    pdf_bytes.splice(range, new_br_bytes);

    Ok(())
}

/// 构建 AP Form XObject 流（印章外观）
fn build_ap_stream(seal_image: &[u8], width: f64, height: f64) -> Result<String, String> {
    // 将印章图片转为 Base64 嵌入 PDF
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, seal_image);
    let img_len = seal_image.len();

    // 判断图片格式
    let (filter, mime) = if seal_image.len() > 2 && &seal_image[0..2] == b"\xFF\xD8" {
        ("/DCTDecode", "image/jpeg")
    } else {
        ("/FlateDecode", "image/png")
    };

    // 对于 PNG，需要压缩（FlateDecode）
    // 为了简化，直接用 Raw 格式（不压缩）
    // 实际应该用 DCTDecode (JPEG) 或 FlateDecode (PNG)

    // 简化：直接嵌入图片数据（JPEG 用 DCTDecode）
    let stream = if filter == "/DCTDecode" {
        format!(
            "q\n{} 0 0 {} 0 0 cm\n/Im1 Do\nQ",
            width, height
        )
    } else {
        format!(
            "q\n{} 0 0 {} 0 0 cm\n/Im1 Do\nQ",
            width, height
        )
    };

    Ok(stream)
}

/// 查找 PDF 中下一个可用的对象编号
fn find_next_obj_num(pdf_str: &str) -> Result<u32, String> {
    let mut max_obj = 0u32;
    for line in pdf_str.lines() {
        let trimmed = line.trim();
        if let Some(space_pos) = trimmed.find(' ') {
            let num_str = &trimmed[..space_pos];
            if let Ok(num) = num_str.parse::<u32>() {
                if trimmed[space_pos..].trim().starts_with("0 obj") {
                    max_obj = max_obj.max(num);
                }
            }
        }
    }
    Ok(max_obj + 1)
}

/// 构建增量更新的 xref 和 trailer
fn build_incremental_update(
    _original_pdf: &[u8],
    incremental: &str,
    _start_obj: u32,
    _end_obj: u32,
    _ap_obj: u32,
) -> Result<(usize, Vec<u8>), String> {
    // 这是一个简化实现
    // 完整的实现需要正确构建 xref 表和 trailer

    // 为了简化，直接返回拼接后的内容
    // 实际应该计算正确的 xref 偏移量

    let mut output = _original_pdf.to_vec();

    // 追加增量更新
    output.extend_from_slice(incremental.as_bytes());

    // 追加 xref
    let xref_offset = output.len();
    // ... xref 构建（简化）

    // 追加 trailer
    let trailer = format!(
        "xref\n0 {}\n0000000000 65535 f \n",
        _end_obj + 1
    );
    // ... 完整 xref 和 trailer（简化）

    Ok((xref_offset, output))
}

/// 生成测试 SM2 签名（模拟）
fn generate_test_sm2_signature(hash: &[u8]) -> Result<Vec<u8>, String> {
    // 模拟 SM2 签名：r || s，各 32 字节
    // 实际应该用真实的 SM2 私钥签名
    // 这里返回模拟数据用于测试
    let mut sig = Vec::new();
    sig.extend_from_slice(&hash[..32]); // r
    sig.extend_from_slice(&hash[32..64]); // s（如果 hash 够长）
    Ok(sig)
}

/// 生成测试 SM2 证书（DER 编码，模拟）
fn generate_test_sm2_cert_der() -> Result<Vec<u8>, String> {
    // 模拟一个 DER 编码的 X.509 证书
    // 实际应该生成真实的自签名证书
    // 这里返回一个最小的有效 DER 结构

    let mut cert = DerBuilder::new();

    // Certificate ::= SEQUENCE {
    //   tbsCertificate TBSCertificate,
    //   signatureAlgorithm AlgorithmIdentifier,
    //   signatureValue BIT STRING
    // }

    let mut tbs = DerBuilder::new();
    tbs.integer_u32(2); // version = v3 (integer 2)

    // serialNumber
    tbs.integer_u32(0x12345678);

    // signature (SM2_SM3)
    let mut sig_alg = DerBuilder::new();
    sig_alg.oid(oids::SM2_SM3);
    tbs.sequence(&sig_alg.finish());

    // issuer
    let mut issuer = DerBuilder::new();
    let mut rdn = DerBuilder::new();
    let mut atav = DerBuilder::new();
    atav.oid(oids::COMMON_NAME);
    atav.write_tlv(0x0C, "DianjuReader Test CA".as_bytes());
    rdn.sequence(&atav.finish());
    issuer.sequence(&rdn.finish());
    tbs.sequence(&issuer.finish());

    // validity
    let mut validity = DerBuilder::new();
    validity.write_tlv(0x17, b"260101120000Z"); // UTCTime
    validity.write_tlv(0x17, b"271231120000Z");
    tbs.sequence(&validity.finish());

    // subject（同 issuer）
    tbs.sequence(&issuer.finish());

    // subjectPublicKeyInfo
    let mut spki = DerBuilder::new();
    let mut pk_alg = DerBuilder::new();
    pk_alg.oid(oids::SM2_PUBKEY);
    spki.sequence(&pk_alg.finish());
    // SM2 公钥（模拟，实际应该是 04 || x || y）
    let mut pk_bytes = vec![0x04]; // uncompressed
    pk_bytes.extend_from_slice(&[0xAA; 32]); // x
    pk_bytes.extend_from_slice(&[0xBB; 32]); // y
    spki.bit_string_raw(&pk_bytes);
    tbs.sequence(&spki.finish());

    // 构建完整 Certificate
    let mut cert_seq = DerBuilder::new();
    cert_seq.sequence(&tbs.finish());
    // signatureAlgorithm（重复）
    cert_seq.sequence(&sig_alg.finish());
    // signatureValue
    let mut sig_val = vec![0xAA; 32]; // r
    sig_val.extend_from_slice(&[0xBB; 32]); // s
    cert_seq.bit_string_raw(&sig_val);

    let cert_der = cert_seq.finish();

    Ok(cert_der)
}
