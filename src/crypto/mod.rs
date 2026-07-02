pub mod sm2;

use serde::{Deserialize, Serialize};

/// 签名算法类型
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum SignAlgorithm {
    /// RSA 签名
    RSA,
    /// SM2 国密签名
    SM2,
}

/// 签名数据
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignData {
    /// 待签名的原始数据（SHA-256 摘要）
    pub origin_data: Vec<u8>,
    /// 签名结果
    pub sign_result: Option<Vec<u8>>,
    /// 签名证书序列号
    pub cert_sn: Option<String>,
    /// 使用的签名算法
    pub algorithm: SignAlgorithm,
    /// 签名时间戳
    pub timestamp: Option<u64>,
}

/// 签名请求
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignRequest {
    pub origin_data: String,   // Base64 编码的原始数据
    pub data_type: String,      // 数据类型: "1"=原文, "2"=摘要
    pub data_format: String,    // 数据格式: "p1", "p7"
    pub seal_id: String,        // 印章 ID
    pub sign_cert_sn: String,   // 签名证书序列号
}

/// 签名响应
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignResponse {
    pub signed_data: String,    // Base64 编码的签名数据
    pub cert_sn: String,        // 证书序列号
    pub algorithm: String,      // 签名算法
}
