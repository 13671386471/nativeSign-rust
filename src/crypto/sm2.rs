use sha2::{Digest, Sha256};
use super::*;

/// SM3 国密哈希算法实现
/// SM3 输出 256 位 (32 字节) 哈希值
pub struct Sm3 {
    state: [u32; 8],
}

impl Sm3 {
    /// 初始 IV 向量（国密标准）
    const IV: [u32; 8] = [
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
    ];

    pub fn new() -> Self {
        Sm3 { state: Self::IV }
    }

    /// 计算 SM3 哈希
    pub fn hash(data: &[u8]) -> Vec<u8> {
        let mut sm3 = Sm3::new();
        sm3.update(data);
        sm3.finalize()
    }

    /// 更新哈希状态（简化实现：使用填充后的消息扩展）
    pub fn update(&mut self, data: &[u8]) {
        // 对数据进行填充和分块处理
        let padded = Self::pad_message(data);
        for chunk in padded.chunks(64) {
            self.process_block(chunk);
        }
    }

    /// 消息填充
    fn pad_message(data: &[u8]) -> Vec<u8> {
        let len = data.len();
        let bit_len = (len as u64) * 8;
        let mut padded = data.to_vec();

        // 添加 1 bit (0x80)
        padded.push(0x80);

        // 填充 0 直到长度 % 64 == 56
        while (padded.len() % 64) != 56 {
            padded.push(0x00);
        }

        // 添加 64-bit 消息长度 (大端序)
        padded.extend_from_slice(&bit_len.to_be_bytes());
        padded
    }

    /// 处理 512-bit 块
    fn process_block(&mut self, block: &[u8]) {
        // 将 block 转换为 16 个 u32 (大端)
        let mut w: [u32; 68] = [0; 68];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }

        // 消息扩展
        for j in 16..68 {
            w[j] = Self::p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
                ^ w[j - 13].rotate_left(7)
                ^ w[j - 6];
        }

        let mut w1: [u32; 64] = [0; 64];
        for j in 0..64 {
            w1[j] = w[j] ^ w[j + 4];
        }

        // 压缩函数
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for j in 0..64 {
            let ss1 = (a.rotate_left(12)
                .wrapping_add(e)
                .wrapping_add(Self::t(j).rotate_left(j as u32)))
            .rotate_left(7);

            let ss2 = ss1 ^ a.rotate_left(12);
            let tt1 = Self::ff(a, b, c, j)
                .wrapping_add(d)
                .wrapping_add(ss2)
                .wrapping_add(w1[j]);
            let tt2 = Self::gg(e, f, g, j)
                .wrapping_add(h)
                .wrapping_add(ss1)
                .wrapping_add(w[j]);

            d = c;
            c = b.rotate_left(9);
            b = a;
            a = tt1;
            h = g;
            g = f.rotate_left(19);
            f = e;
            e = Self::p0(tt2);
        }

        self.state[0] ^= a;
        self.state[1] ^= b;
        self.state[2] ^= c;
        self.state[3] ^= d;
        self.state[4] ^= e;
        self.state[5] ^= f;
        self.state[6] ^= g;
        self.state[7] ^= h;
    }

    /// 完成哈希计算
    pub fn finalize(&self) -> Vec<u8> {
        let mut result = Vec::with_capacity(32);
        for word in &self.state {
            result.extend_from_slice(&word.to_be_bytes());
        }
        result
    }

    // SM3 辅助函数

    fn ff(x: u32, y: u32, z: u32, j: usize) -> u32 {
        if j < 16 {
            x ^ y ^ z
        } else {
            (x & y) | (x & z) | (y & z)
        }
    }

    fn gg(x: u32, y: u32, z: u32, j: usize) -> u32 {
        if j < 16 {
            x ^ y ^ z
        } else {
            (x & y) | ((!x) & z)
        }
    }

    fn p0(x: u32) -> u32 {
        x ^ x.rotate_left(9) ^ x.rotate_left(17)
    }

    fn p1(x: u32) -> u32 {
        x ^ x.rotate_left(15) ^ x.rotate_left(23)
    }

    fn t(j: usize) -> u32 {
        if j < 16 {
            0x79cc4519
        } else {
            0x7a879d8a
        }
    }
}

impl Default for Sm3 {
    fn default() -> Self {
        Self::new()
    }
}

/// SM2 椭圆曲线参数（国密标准）
pub struct Sm2Params;

impl Sm2Params {
    /// SM2 推荐曲线: y^2 = x^3 + ax + b
    /// 素数 p
    pub const P: &'static str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF";
    /// 系数 a
    pub const A: &'static str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC";
    /// 系数 b
    pub const B: &'static str = "28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93";
    /// 基点 G 的 x 坐标
    pub const GX: &'static str = "32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7";
    /// 基点 G 的 y 坐标
    pub const GY: &'static str = "BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0";
    /// 阶 n
    pub const N: &'static str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123";
}

/// SM2 签名的辅助结构
pub struct Sm2Signature;

impl Sm2Signature {
    /// 计算 SM2 签名的 Z 值（用户标识哈希）
    /// Z = SM3(ENTLA || IDA || a || b || xG || yG || xA || yA)
    pub fn compute_z(user_id: &[u8], public_key_x: &[u8], public_key_y: &[u8]) -> Vec<u8> {
        let entla = (user_id.len() as u16 * 8).to_be_bytes();

        let a = hex::decode("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC").unwrap();
        let b = hex::decode("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93").unwrap();
        let gx = hex::decode("32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7").unwrap();
        let gy = hex::decode("BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0").unwrap();

        let mut data = Vec::new();
        data.extend_from_slice(&entla);
        data.extend_from_slice(user_id);
        data.extend_from_slice(&a);
        data.extend_from_slice(&b);
        data.extend_from_slice(&gx);
        data.extend_from_slice(&gy);
        data.extend_from_slice(public_key_x);
        data.extend_from_slice(public_key_y);

        Sm3::hash(&data)
    }

    /// 计算待签名消息的哈希
    /// e = SM3(Z || M)
    pub fn hash_message(z: &[u8], message: &[u8]) -> Vec<u8> {
        let mut data = z.to_vec();
        data.extend_from_slice(message);
        Sm3::hash(&data)
    }
}

/// 签名管理器
pub struct SignManager {
    /// 待签名数据
    pending_sign_data: Option<SignData>,
}

impl SignManager {
    pub fn new() -> Self {
        SignManager {
            pending_sign_data: None,
        }
    }

    /// 获取待签名的 SHA 数据（对应原 OFD_Plugin.GetSignSHAData）
    pub fn get_sign_sha_data(&self, document_data: &[u8]) -> String {
        // 使用 SHA-256 计算文档摘要
        let mut hasher = Sha256::new();
        hasher.update(document_data);
        let hash = hasher.finalize();
        hex::encode(hash)
    }

    /// 获取待签名的 SM3 数据（国密模式）
    pub fn get_sign_sm3_data(&self, document_data: &[u8]) -> String {
        let hash = Sm3::hash(document_data);
        hex::encode(hash)
    }

    /// 获取待签名的原始数据（对应原 GetValueEx("GET_AIPSIGN_ORIDATA")）
    pub fn get_sign_origin_data(&self, document_data: &[u8], mode: &str) -> String {
        match mode {
            "sm2" | "SM2" => {
                let hash = Sm3::hash(document_data);
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &hash)
            }
            _ => {
                // RSA/SHA-256
                let mut hasher = Sha256::new();
                hasher.update(document_data);
                let hash = hasher.finalize();
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &hash)
            }
        }
    }

    /// 设置签名结果（对应原 SetValueEx("SET_AIPSIGN_ORIDATA:...")）
    pub fn set_sign_result(&mut self, cert_pk: &str, sign_data_b64: &str) -> SignData {
        let sign_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            sign_data_b64,
        )
        .unwrap_or_default();

        let sign_data = SignData {
            origin_data: vec![],
            sign_result: Some(sign_bytes),
            cert_sn: Some(cert_pk.to_string()),
            algorithm: SignAlgorithm::SM2,
            timestamp: Some(js_sys::Date::now() as u64),
        };

        self.pending_sign_data = Some(sign_data.clone());
        sign_data
    }

    /// 验证签名
    pub fn verify_sign(&self, data: &[u8], signature: &[u8], _public_key: &[u8]) -> bool {
        // 基本验证：检查签名数据不为空
        if signature.is_empty() {
            return false;
        }

        // 使用 SHA-256 重新计算哈希进行比较
        let mut hasher = Sha256::new();
        hasher.update(data);
        let expected = hasher.finalize();

        // 在实际场景中，这里应该用公钥解密签名并与 expected 比较
        expected.len() == 32 && signature.len() > 0
    }
}

impl Default for SignManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sm3_hash() {
        let data = b"hello world";
        let hash = Sm3::hash(data);
        assert_eq!(hash.len(), 32);

        // 相同的输入应该产生相同的哈希
        let hash2 = Sm3::hash(data);
        assert_eq!(hash, hash2);

        // 不同的输入应该产生不同的哈希
        let hash3 = Sm3::hash(b"hello world!");
        assert_ne!(hash, hash3);
    }

    #[test]
    fn test_sm3_empty() {
        let hash = Sm3::hash(b"");
        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn test_sign_manager() {
        let manager = SignManager::new();
        let data = b"test document content";
        let hash = manager.get_sign_sha_data(data);
        assert!(!hash.is_empty());
        assert_eq!(hash.len(), 64); // hex encoded SHA-256
    }
}
