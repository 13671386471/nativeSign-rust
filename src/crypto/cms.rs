// ASN.1 DER 编码原语
// 用于构建 CMS/PKCS#7 数字签名结构

pub struct DerBuilder {
    data: Vec<u8>,
}

impl DerBuilder {
    pub fn new() -> Self {
        DerBuilder { data: Vec::new() }
    }

    pub fn finish(self) -> Vec<u8> {
        self.data
    }

    // ---- 基础类型 ----

    /// BOOLEAN TRUE
    pub fn boolean_true(&mut self) -> &mut Self {
        self.data.push(0x01); // BOOLEAN
        self.data.push(0x01); // length
        self.data.push(0xFF); // TRUE
        self
    }

    /// INTEGER
    pub fn integer(&mut self, value: &[u8]) -> &mut Self {
        let value = Self::strip_leading_zeros(value);
        let tag = 0x02; // INTEGER
        if value.len() == 0 || (value[0] & 0x80) != 0 {
            // 需要前导 0x00
            let mut with_zero = Vec::new();
            with_zero.push(0x00);
            with_zero.extend_from_slice(value);
            self.write_tlv(tag, &with_zero)
        } else {
            self.write_tlv(tag, value)
        }
    }

    /// INTEGER from u32
    pub fn integer_u32(&mut self, value: u32) -> &mut Self {
        let bytes = if value == 0 {
            vec![0x00]
        } else {
            let mut b = value.to_be_bytes().to_vec();
            while b.len() > 1 && b[0] == 0x00 {
                b.remove(0);
            }
            b
        };
        self.integer(&bytes)
    }

    /// OCTET STRING
    pub fn octet_string(&mut self, value: &[u8]) -> &mut Self {
        self.write_tlv(0x04, value)
    }

    /// BIT STRING（无前导字节，raw bits）
    pub fn bit_string_raw(&mut self, value: &[u8]) -> &mut Self {
        let mut content = Vec::new();
        content.push(0x00); // 未使用位数 = 0
        content.extend_from_slice(value);
        self.write_tlv(0x03, &content)
    }

    /// NULL
    pub fn null(&mut self) -> &mut Self {
        self.data.push(0x05);
        self.data.push(0x00);
        self
    }

    /// Object Identifier
    pub fn oid(&mut self, oid: &[u32]) -> &mut Self {
        let encoded = Self::encode_oid(oid);
        self.write_tlv(0x06, &encoded)
        }
        
    /// SEQUENCE
    pub fn sequence(&mut self, content: &[u8]) -> &mut Self {
        self.write_tlv(0x30, content)
    }

    /// SET
    pub fn set(&mut self, content: &[u8]) -> &mut Self {
        self.write_tlv(0x31, content)
    }

    /// IMPLICIT [0] — 将 content 用 context-specific [0] 标签包装
    pub fn implicit_0(&mut self, content: &[u8]) -> &mut Self {
        // constructed, context-specific [0]
        self.write_tlv(0xA0, content)
    }

    /// IMPLICIT [1]
    pub fn implicit_1(&mut self, content: &[u8]) -> &mut Self {
        self.write_tlv(0xA1, content)
    }

    /// IMPLICIT [3]（用于 SignerInfo 中的 unsignedAttrs）
    pub fn implicit_3(&mut self, content: &[u8]) -> &mut Self {
        self.write_tlv(0xA3, content)
    }

    // ---- 高级构造 ----

    /// 写入一个完整 TLV
    fn write_tlv(&mut self, tag: u8, value: &[u8]) -> &mut Self {
        self.data.push(tag);
        self.write_length(value.len());
        self.data.extend_from_slice(value);
        self
    }

    fn write_length(&mut self, len: usize) {
        if len < 0x80 {
            self.data.push(len as u8);
        } else if len <= 0xFF {
            self.data.push(0x81);
            self.data.push(len as u8);
        } else {
            self.data.push(0x82);
            self.data.push((len >> 8) as u8);
            self.data.push(len as u8);
        }
    }

    fn strip_leading_zeros(data: &[u8]) -> &[u8] {
        let mut start = 0;
        while start < data.len() && data[start] == 0x00 {
            start += 1;
        }
        if start == data.len() {
            &[0x00]
        } else {
            &data[start..]
        }
    }

    // OID 编码（ISO/IEC 8825-1）
    // 前两个分量编码为 40*x + y
    fn encode_oid(oid: &[u32]) -> Vec<u8> {
        if oid.len() < 2 {
            return Vec::new();
        }
        let mut result = Vec::new();
        // 第一个字节 = 40*oid[0] + oid[1]
        result.push((40 * oid[0] + oid[1]) as u8);
        for &component in &oid[2..] {
            Self::encode_base128(&mut result, component);
        }
        result
    }

    fn encode_base128(buf: &mut Vec<u8>, mut value: u32) {
        if value == 0 {
            buf.push(0x00);
            return;
        }
        let mut bytes = Vec::new();
        while value > 0 {
            bytes.push((value & 0x7F) as u8);
            value >>= 7;
        }
        bytes.reverse();
        for (i, b) in bytes.iter().enumerate() {
            if i < bytes.len() - 1 {
                buf.push(b | 0x80);
            } else {
                buf.push(*b);
            }
        }
    }
}

// CMS/PKCS#7 相关 OID 常量（SM2/SM3 国密）
pub mod oids {
    // 常用 OID
    pub const PKCS7_SIGNED_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 2];
    pub const PKCS7_DATA: &[u32]        = &[1, 2, 840, 113549, 1, 7, 1];

    // 摘要算法
    pub const SM3: &[u32]               = &[1, 2, 156, 10197, 1, 401];
    pub const SHA256: &[u32]            = &[2, 16, 840, 1, 101, 3, 4, 2, 1];

    // 签名算法
    pub const SM2_SM3: &[u32]           = &[1, 2, 156, 10197, 1, 501];
    pub const RSA_WITH_SHA256: &[u32]   = &[1, 2, 840, 113549, 1, 1, 11];

    // 密钥类型
    pub const EC_PUBLIC_KEY: &[u32]     = &[1, 2, 840, 10045, 2, 1];
    pub const SM2_PUBKEY: &[u32]        = &[1, 2, 156, 10197, 1, 301];

    // X.509
    pub const COMMON_NAME: &[u32]       = &[2, 5, 4, 3];
    pub const COUNTRY: &[u32]           = &[2, 5, 4, 6];
    pub const ORGANIZATION: &[u32]      = &[2, 5, 4, 10];
    pub const SHA1_WITH_RSA: &[u32]     = &[1, 2, 840, 113549, 1, 1, 5];

    // 内容类型属性
    pub const CONTENT_TYPE: &[u32]      = &[1, 2, 840, 113549, 1, 9, 3];
    pub const MESSAGE_DIGEST: &[u32]    = &[1, 2, 840, 113549, 1, 9, 4];
    pub const SIGNING_TIME: &[u32]      = &[1, 2, 840, 113549, 1, 9, 5];
}

// 构建 CMS SignedData 结构
pub struct CmsBuilder {
    der: DerBuilder,
}

impl CmsBuilder {
    /// 构建 CMS SignedData（SM2/SM3 国密）
    /// - cert_der: 签名者证书（DER 编码）
    /// - signed_attrs_der: 已编码的 SignedAttributes（IMPLICIT [0] SET OF）
    /// - signature: SM2 签名值（r||s，各 32 字节，共 64 字节）
    /// - content: 被签名的内容（通常是 PDF 哈希的 DER 编码，或 encapContentInfo）
    pub fn build_sm2_signed_data(
        cert_der: &[u8],
        signed_attrs_der: &[u8],
        signature: &[u8],
    ) -> Vec<u8> {
        let mut outer = DerBuilder::new();

        // ContentInfo ::= SEQUENCE {
        //   contentType  OBJECT IDENTIFIER (pkcs7-signedData),
        //   content      [0] EXPLICIT ANY DEFINED BY contentType
        // }
        let mut content_info = DerBuilder::new();

        // contentType = pkcs7-signedData
        content_info.oid(oids::PKCS7_SIGNED_DATA);

        // content = [0] EXPLICIT SignedData
        let signed_data = Self::build_signed_data_inner(cert_der, signed_attrs_der, signature);
        let mut content_der = DerBuilder::new();
        content_der.write_tlv(0xA0, &signed_data);

        // 把 contentType + content 组成 SEQUENCE
        let mut seq = DerBuilder::new();
        let mut inner = DerBuilder::new();
        inner.oid(oids::PKCS7_SIGNED_DATA);
        inner.write_tlv(0xA0, &signed_data);
        let inner_bytes = inner.finish();
        seq.sequence(&inner_bytes);

        seq.finish()
    }

    fn build_signed_data_inner(
        cert_der: &[u8],
        signed_attrs_der: &[u8],
        signature: &[u8],
    ) -> Vec<u8> {
        let mut sd = DerBuilder::new();

        // SignedData ::= SEQUENCE {
        //   version              CMSVersion (INTEGER),
        //   digestAlgorithms     DigestAlgorithmIdentifiers (SET OF),
        //   encapContentInfo     EncapsulatedContentInfo,
        //   certificates    [0]  IMPLICIT CertificateSet OPTIONAL,
        //   crls            [1]  IMPLICIT RevocationInfoChoices OPTIONAL,
        //   signerInfos          SignerInfos
        // }

        // version = 1 (INTEGER)
        sd.integer_u32(1);

        // digestAlgorithms = SET OF DigestAlgorithmIdentifier
        // DigestAlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
        let mut da = DerBuilder::new();
        let mut dai = DerBuilder::new();
        dai.oid(oids::SM3);
        dai.null(); // SM3 参数通常省略或 NULL
        let dai_bytes = dai.finish();
        da.sequence(&dai_bytes);
        let da_bytes = da.finish();
        sd.set(&da_bytes);

        // encapContentInfo = SEQUENCE { contentType OID, content [0] EXPLICIT OPTIONAL }
        // 对于 PDF 签名，通常用 detached signature（没有 encapContent），所以 contentType=data, content 省略
        let mut eci = DerBuilder::new();
        eci.oid(oids::PKCS7_DATA);
        // detached signature: 不嵌入 content
        let eci_bytes = eci.finish();
        sd.sequence(&eci_bytes);

        // certificates [0] IMPLICIT
        sd.implicit_0(cert_der);

        // signerInfos = SET OF SignerInfo
        let signer_info = Self::build_signer_info(signed_attrs_der, signature);
        let mut si_set = DerBuilder::new();
        si_set.sequence(&signer_info);
        let si_bytes = si_set.finish();
        sd.set(&si_bytes);

        sd.finish()
    }

    fn build_signer_info(signed_attrs_der: &[u8], signature: &[u8]) -> Vec<u8> {
        let mut si = DerBuilder::new();

        // SignerInfo ::= SEQUENCE {
        //   version            CMSVersion,
        //   sid               SignerIdentifier,
        //   digestAlgorithm   DigestAlgorithmIdentifier,
        //   signedAttrs  [0]  IMPLICIT SignedAttributes OPTIONAL,
        //   signatureAlgorithm SignatureAlgorithmIdentifier,
        //   signature         SignatureValue,
        //   unsignedAttrs [1] IMPLICIT UnsignedAttributes OPTIONAL
        // }

        // version = 1
        si.integer_u32(1);

        // sid = IssuerAndSerialNumber（用证书中的信息）
        // 简化处理：用固定的 issuer 和 serialNumber
        let mut sid = DerBuilder::new();
        // IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber INTEGER }
        let mut issuer = DerBuilder::new();
        // Name ::= SEQUENCE OF RelativeDistinguishedName
        // RDN ::= SET OF AttributeTypeAndValue
        // AttributeTypeAndValue ::= SEQUENCE { type OID, value ANY }
        let mut rdn = DerBuilder::new();
        let mut atav = DerBuilder::new();
        atav.oid(oids::COMMON_NAME);
        // CN = "DianjuReader Test"
        atav.write_tlv(0x0C, "DianjuReader Test".as_bytes()); // UTF8String
        let atav_bytes = atav.finish();
        rdn.sequence(&atav_bytes);
        let rdn_bytes = rdn.finish();
        issuer.sequence(&rdn_bytes);
        sid.sequence(&issuer.finish());
        sid.integer_u32(0x12345678); // 测试序列号
        si.sequence(&sid.finish());

        // digestAlgorithm
        let mut da = DerBuilder::new();
        da.oid(oids::SM3);
        da.null();
        si.sequence(&da.finish());

        // signedAttrs [0] IMPLICIT
        // signedAttrs 必须是 DER 编码的 SET OF，且用 IMPLICIT [0] 标签
        si.implicit_0(signed_attrs_der);

        // signatureAlgorithm
        let mut sa = DerBuilder::new();
        sa.oid(oids::SM2_SM3);
        // SM2 签名算法参数通常为空
        si.sequence(&sa.finish());

        // signature = BIT STRING（SM2 签名值 r||s）
        si.bit_string_raw(signature);

        si.finish()
    }

    /// 构建 SignedAttributes（SET OF Attribute，用 IMPLICIT [0] 包装）
    /// 返回的内容直接传给 build_sm2_signed_data 的 signed_attrs_der 参数
    /// 注意：signedAttrs 的 DER 编码必须与签名时使用的完全一样（不能重新编码）
    pub fn build_signed_attrs_pdf(content_type_oid: &[u32], message_digest: &[u8]) -> Vec<u8> {
        let mut attrs = DerBuilder::new();

        // 1. ContentType 属性
        let mut ct_attr = DerBuilder::new();
        ct_attr.oid(oids::CONTENT_TYPE);
        let mut ct_values = DerBuilder::new();
        ct_values.oid(content_type_oid);
        ct_attr.set(&ct_values.finish());
        attrs.sequence(&ct_attr.finish());

        // 2. MessageDigest 属性
        let mut md_attr = DerBuilder::new();
        md_attr.oid(oids::MESSAGE_DIGEST);
        let mut md_values = DerBuilder::new();
        md_values.octet_string(message_digest);
        md_attr.set(&md_values.finish());
        attrs.sequence(&md_attr.finish());

        // 3. SigningTime 属性（可选）
        let mut st_attr = DerBuilder::new();
        st_attr.oid(oids::SIGNING_TIME);
        let mut st_values = DerBuilder::new();
        // signingTime = Time ::= CHOICE { utcTime UTCTime, generalTime GeneralizedTime }
        // 用 GeneralizedTime: "20260101120000Z" 格式
        let time_str = b"20260101120000Z";
        st_values.write_tlv(0x18, time_str); // GeneralizedTime tag = 0x18
        st_attr.set(&st_values.finish());
        attrs.sequence(&st_attr.finish());

        // 返回 SET OF 的 DER 编码（不含 IMPLICIT [0] 标签）
        // IMPLICIT [0] 标签由调用者添加
        let mut set_builder = DerBuilder::new();
        set_builder.set(&attrs.finish());
        set_builder.finish()
    }
}
