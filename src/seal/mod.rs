pub mod engine;

use serde::{Deserialize, Serialize};

/// 签章类型
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum SealType {
    /// 位置章 - 指定精确坐标放置
    Position,
    /// 关键字章 - 根据文本关键词定位
    Keyword,
    /// 骑缝章 - 跨页章（跨页面边缘）
    CrossPage,
}

/// 签章模式
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum SealMode {
    /// 外部签名模式 (适用于 PDF/OFD)
    ExternalSign,
    /// 内嵌签名模式
    InternalSign,
}

/// 签章位置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealPosition {
    pub page: u32,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// 签章数据
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealData {
    pub id: String,
    pub seal_type: SealType,
    pub position: SealPosition,
    pub image_data: Vec<u8>,
    pub image_format: String,
    /// 关键字（用于 Keyword 类型签章）
    pub keyword: Option<String>,
    /// 骑缝章跨页范围
    pub cross_page_range: Option<(u32, u32)>,
    /// 附加元数据
    pub metadata: serde_json::Value,
}

/// 签章列表项（用于前端展示）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealListItem {
    pub id: String,
    pub seal_type: String,
    pub page: u32,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}
