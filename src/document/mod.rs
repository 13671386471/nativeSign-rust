pub mod ofd;
pub mod pdf;

use serde::{Deserialize, Serialize};

/// 支持的文档类型
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum DocType {
    OFD,
    PDF,
    Unknown,
}

impl DocType {
    pub fn from_extension(ext: &str) -> Self {
        match ext.to_lowercase().as_str() {
            "ofd" => DocType::OFD,
            "pdf" => DocType::PDF,
            _ => DocType::Unknown,
        }
    }

    pub fn from_bytes(data: &[u8]) -> Self {
        if data.len() < 4 {
            return DocType::Unknown;
        }
        // PDF magic bytes: %PDF
        if &data[0..4] == b"%PDF" {
            return DocType::PDF;
        }
        // OFD is a ZIP file: PK\x03\x04
        if &data[0..4] == b"PK\x03\x04" {
            return DocType::OFD;
        }
        DocType::Unknown
    }
}

/// 页面信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageInfo {
    pub index: u32,
    pub width: f64,
    pub height: f64,
}

/// 文档元信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocMeta {
    pub title: String,
    pub author: String,
    pub page_count: u32,
    pub doc_type: String,
    pub file_size: u64,
    pub creation_date: String,
    pub pages: Vec<PageInfo>,
}

/// 文本块（用于关键字签章定位）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextBlock {
    pub page: u32,
    pub text: String,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// 文档 trait - 所有文档类型必须实现
pub trait Document: Send {
    fn page_count(&self) -> u32;
    fn get_page_width(&self, page: u32) -> Option<f64>;
    fn get_page_height(&self, page: u32) -> Option<f64>;
    fn get_meta(&self) -> &DocMeta;
    fn get_page_data(&self, page: u32) -> Option<Vec<u8>>;
    fn get_page_images(&self, page: u32) -> Vec<ImageResource>;
    fn search_text(&self, keyword: &str) -> Vec<TextBlock>;
    fn get_raw_data(&self) -> Vec<u8>;
    fn doc_type(&self) -> DocType;
}

/// 图片资源
#[derive(Debug, Clone)]
pub struct ImageResource {
    pub id: String,
    pub data: Vec<u8>,
    pub mime_type: String,
    pub width: f64,
    pub height: f64,
}
