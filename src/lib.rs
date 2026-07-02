mod crypto;
mod document;
mod render;
mod seal;

use crypto::sm2::SignManager;
use document::{DocMeta, DocType, Document};
use document::ofd::OfdDocument;
use document::pdf::PdfDocument;
use seal::engine::SealEngine;
use seal::{SealData, SealPosition, SealType};

use std::cell::RefCell;
use std::collections::HashMap;

use wasm_bindgen::prelude::*;
use web_sys::console;

// ============================================================
// 全局状态（线程局部存储，WASM 单线程模式下安全）
// ============================================================

thread_local! {
    static STATE: RefCell<Option<ReaderState>> = RefCell::new(None);
}

struct ReaderState {
    /// 当前打开的文档
    document: Option<Box<dyn Document>>,
    /// 文档元信息
    doc_meta: Option<DocMeta>,
    /// 当前页码
    current_page: u32,
    /// 缩放比例
    zoom: f64,
    /// 签章引擎
    seal_engine: SealEngine,
    /// 签名管理器
    sign_manager: SignManager,
    /// 页面模式
    page_mode: String,
    /// 视图类型
    view_type: String,
    /// 是否已初始化
    initialized: bool,
    /// 工具栏可见性
    toolbar_visible: bool,
    /// 滚动条可见性
    scrollbar_visible: bool,
    /// JS 环境值
    js_env: String,
    /// 自定义属性存储
    properties: HashMap<String, String>,
}

impl ReaderState {
    fn new() -> Self {
        ReaderState {
            document: None,
            doc_meta: None,
            current_page: 0,
            zoom: 1.0,
            seal_engine: SealEngine::new(),
            sign_manager: SignManager::new(),
            page_mode: "single".to_string(),
            view_type: "fit_width".to_string(),
            initialized: false,
            toolbar_visible: true,
            scrollbar_visible: true,
            js_env: String::new(),
            properties: HashMap::new(),
        }
    }
}

// ============================================================
// WASM 公开 API - 对应原 OFD_Plugin 接口
// ============================================================

/// 初始化应用
/// 对应原 OFD_Plugin._InitApplication
#[wasm_bindgen]
pub fn init_application() {
    console::log_1(&"DianjuReader-RS: 初始化应用...".into());
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        *s = Some(ReaderState::new());
        s.as_mut().unwrap().initialized = true;
    });
    console::log_1(&"DianjuReader-RS: 初始化完成".into());
}

/// 销毁应用
/// 对应原 OFD_Plugin._DestroyApplication
#[wasm_bindgen]
pub fn destroy_application() {
    STATE.with(|state| {
        *state.borrow_mut() = None;
    });
    console::log_1(&"DianjuReader-RS: 应用已销毁".into());
}

/// 检查是否已初始化
#[wasm_bindgen]
pub fn is_initialized() -> bool {
    STATE.with(|state| state.borrow().as_ref().map(|s| s.initialized).unwrap_or(false))
}

/// 加载文档
/// 对应原 OFD_Plugin.LoadFile / openFile
#[wasm_bindgen]
pub fn load_document(data: Vec<u8>, file_type: Option<String>) -> Result<String, JsValue> {
    let doc_type = if let Some(ft) = &file_type {
        DocType::from_extension(ft)
    } else {
        DocType::from_bytes(&data)
    };

    let (document, meta): (Box<dyn Document>, DocMeta) = match doc_type {
        DocType::PDF => {
            let pdf = PdfDocument::parse(data)
                .map_err(|e| JsValue::from_str(&format!("PDF 加载失败: {}", e)))?;
            let meta = pdf.get_meta().clone();
            (Box::new(pdf), meta)
        }
        DocType::OFD => {
            let ofd = OfdDocument::parse(data)
                .map_err(|e| JsValue::from_str(&format!("OFD 加载失败: {}", e)))?;
            let meta = ofd.get_meta().clone();
            (Box::new(ofd), meta)
        }
        DocType::Unknown => {
            return Err(JsValue::from_str("不支持的文档格式"));
        }
    };

    let meta_json = serde_json::to_string(&meta)
        .unwrap_or_else(|_| "{}".to_string());

    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.document = Some(document);
            s.doc_meta = Some(meta);
            s.current_page = 0;
        }
    });

    console::log_1(&format!("DianjuReader-RS: 文档加载成功 - {}", meta_json).into());
    Ok(meta_json)
}

/// 获取文档元信息 JSON
#[wasm_bindgen]
pub fn get_doc_meta() -> JsValue {
    STATE.with(|state| {
        let s = state.borrow();
        if let Some(ref s) = *s {
            if let Some(ref meta) = s.doc_meta {
                return JsValue::from_str(
                    &serde_json::to_string(meta).unwrap_or_else(|_| "{}".to_string()),
                );
            }
        }
        JsValue::NULL
    })
}

/// 获取总页数
/// 对应原 OFD_Plugin.GetPageCount
#[wasm_bindgen]
pub fn get_page_count() -> u32 {
    STATE.with(|state| {
        let s = state.borrow();
        s.as_ref()
            .and_then(|s| s.doc_meta.as_ref())
            .map(|m| m.page_count)
            .unwrap_or(0)
    })
}

/// 获取指定页面的宽度
#[wasm_bindgen]
pub fn get_page_width(page: u32) -> f64 {
    STATE.with(|state| {
        let s = state.borrow();
        s.as_ref()
            .and_then(|s| s.document.as_ref())
            .and_then(|d| d.get_page_width(page))
            .unwrap_or(0.0)
    })
}

/// 获取指定页面的高度
#[wasm_bindgen]
pub fn get_page_height(page: u32) -> f64 {
    STATE.with(|state| {
        let s = state.borrow();
        s.as_ref()
            .and_then(|s| s.document.as_ref())
            .and_then(|d| d.get_page_height(page))
            .unwrap_or(0.0)
    })
}

/// 获取当前页码
/// 对应原 OFD_Plugin.GetCurrPage
#[wasm_bindgen]
pub fn get_current_page() -> u32 {
    STATE.with(|state| {
        state
            .borrow()
            .as_ref()
            .map(|s| s.current_page)
            .unwrap_or(0)
    })
}

/// 设置当前页码
/// 对应原 OFD_Plugin.SetCurrPage
#[wasm_bindgen]
pub fn set_current_page(page: u32) -> bool {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            let max_page = s.doc_meta.as_ref().map(|m| m.page_count).unwrap_or(1);
            if page < max_page {
                s.current_page = page;
                return true;
            }
        }
        false
    })
}

/// 翻到下一页
#[wasm_bindgen]
pub fn next_page() -> bool {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            let max_page = s.doc_meta.as_ref().map(|m| m.page_count).unwrap_or(1);
            if s.current_page + 1 < max_page {
                s.current_page += 1;
                return true;
            }
        }
        false
    })
}

/// 翻到上一页
#[wasm_bindgen]
pub fn prev_page() -> bool {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            if s.current_page > 0 {
                s.current_page -= 1;
                return true;
            }
        }
        false
    })
}

/// 获取当前缩放比例
#[wasm_bindgen]
pub fn get_zoom() -> f64 {
    STATE.with(|state| {
        state.borrow().as_ref().map(|s| s.zoom).unwrap_or(1.0)
    })
}

/// 设置缩放比例
/// 对应原 OFD_Plugin.SetZoomMode
#[wasm_bindgen]
pub fn set_zoom(zoom: f64) {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.zoom = zoom.max(0.1).min(5.0);
        }
    });
}

/// 放大
#[wasm_bindgen]
pub fn zoom_in() -> f64 {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.zoom = (s.zoom * 1.25).min(5.0);
            return s.zoom;
        }
        1.0
    })
}

/// 缩小
#[wasm_bindgen]
pub fn zoom_out() -> f64 {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.zoom = (s.zoom / 1.25).max(0.1);
            return s.zoom;
        }
        1.0
    })
}

/// 获取文档类型
/// 对应原 OFD_Plugin.GetDocType
#[wasm_bindgen]
pub fn get_doc_type() -> String {
    STATE.with(|state| {
        let s = state.borrow();
        s.as_ref()
            .and_then(|s| s.doc_meta.as_ref())
            .map(|m| m.doc_type.clone())
            .unwrap_or_else(|| "unknown".to_string())
    })
}

/// 获取文件大小
/// 对应原 OFD_Plugin.GetCurrFileSize
#[wasm_bindgen]
pub fn get_file_size() -> u64 {
    STATE.with(|state| {
        let s = state.borrow();
        s.as_ref()
            .and_then(|s| s.doc_meta.as_ref())
            .map(|m| m.file_size)
            .unwrap_or(0)
    })
}

/// 文档是否已打开
/// 对应原 OFD_Plugin.IsOpened
#[wasm_bindgen]
pub fn is_opened() -> bool {
    STATE.with(|state| {
        state.borrow().as_ref().map(|s| s.document.is_some()).unwrap_or(false)
    })
}

// ============================================================
// 签章相关 API
// ============================================================

/// 设置签章模式
/// mode: 1 = 外部签名 (OFD/PDF)
#[wasm_bindgen]
pub fn set_seal_mode(mode: u32) {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            match mode {
                1 => s.seal_engine.set_mode(seal::SealMode::ExternalSign),
                _ => s.seal_engine.set_mode(seal::SealMode::InternalSign),
            }
        }
    });
}

/// 设置单章模式
#[wasm_bindgen]
pub fn set_single_mode(single: bool) {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.seal_engine.set_single_mode(single);
        }
    });
}

/// 添加签章
/// image_data: 印章图片的字节数据 (PNG/JPEG)
/// seal_type: "position", "keyword", "cross_page"
/// page: 页码
/// x, y, width, height: 签章位置和大小
#[wasm_bindgen]
pub fn add_seal(
    image_data: Vec<u8>,
    seal_type: &str,
    page: u32,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    keyword: Option<String>,
) -> Result<String, JsValue> {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            let st = match seal_type {
                "keyword" => SealType::Keyword,
                "cross_page" => SealType::CrossPage,
                _ => SealType::Position,
            };

            // 检测图片格式
            let format = if image_data.len() > 4 && &image_data[1..4] == b"PNG" {
                "png"
            } else if image_data.len() > 2 && &image_data[0..2] == b"\xff\xd8" {
                "jpeg"
            } else {
                "png"
            };

            let seal_data = SealData {
                id: String::new(), // 由引擎生成
                seal_type: st,
                position: SealPosition { page, x, y, width, height },
                image_data,
                image_format: format.to_string(),
                keyword,
                cross_page_range: None,
                metadata: serde_json::json!({}),
            };

            let id = s.seal_engine.add_seal(seal_data);
            Ok(id)
        } else {
            Err(JsValue::from_str("应用未初始化"))
        }
    })
}

/// 删除签章
#[wasm_bindgen]
pub fn remove_seal(seal_id: &str) -> Result<(), JsValue> {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.seal_engine
                .remove_seal(seal_id)
                .map_err(|e| JsValue::from_str(&e))
        } else {
            Err(JsValue::from_str("应用未初始化"))
        }
    })
}

/// 获取签章列表 JSON
/// 对应原 OFD_Plugin.GetSealListJson
#[wasm_bindgen]
pub fn get_seal_list_json() -> JsValue {
    STATE.with(|state| {
        let s = state.borrow();
        if let Some(ref s) = *s {
            let list = s.seal_engine.get_seal_list();
            JsValue::from_str(
                &serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_string()),
            )
        } else {
            JsValue::from_str("[]")
        }
    })
}

/// 获取当前页的所有签章
#[wasm_bindgen]
pub fn get_page_seals() -> JsValue {
    STATE.with(|state| {
        let s = state.borrow();
        if let Some(ref s) = *s {
            let current_page = s.current_page;
            let seals: Vec<_> = s
                .seal_engine
                .get_page_seals(current_page)
                .into_iter()
                .map(|seal| serde_json::json!({
                    "id": seal.id,
                    "type": format!("{:?}", seal.seal_type),
                    "page": seal.position.page,
                    "x": seal.position.x,
                    "y": seal.position.y,
                    "width": seal.position.width,
                    "height": seal.position.height,
                    "format": seal.image_format,
                }))
                .collect();
            JsValue::from_str(
                &serde_json::to_string(&seals).unwrap_or_else(|_| "[]".to_string()),
            )
        } else {
            JsValue::from_str("[]")
        }
    })
}

/// 获取签章图片数据（Base64）
#[wasm_bindgen]
pub fn get_seal_image(seal_id: &str) -> JsValue {
    STATE.with(|state| {
        let s = state.borrow();
        if let Some(ref s) = *s {
            if let Some(seal) = s.seal_engine.get_seal(seal_id) {
                let b64 = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    &seal.image_data,
                );
                return JsValue::from_str(&b64);
            }
        }
        JsValue::NULL
    })
}

// ============================================================
// 数字签名相关 API
// ============================================================

/// 获取待签名的 SHA 摘要数据（Hex 编码）
/// 对应原 OFD_Plugin.GetSignSHAData
#[wasm_bindgen]
pub fn get_sign_sha_data() -> String {
    STATE.with(|state| {
        let s = state.borrow();
        if let Some(ref s) = *s {
            if let Some(ref doc) = s.document {
                return s.sign_manager.get_sign_sha_data(&doc.get_raw_data());
            }
        }
        String::new()
    })
}

/// 获取待签名的原始数据（Base64，SM3 国密模式）
/// 对应原 OFD_Plugin.GetValueEx("GET_AIPSIGN_ORIDATA")
#[wasm_bindgen]
pub fn get_sign_origin_data(mode: Option<String>) -> String {
    STATE.with(|state| {
        let s = state.borrow();
        if let Some(ref s) = *s {
            if let Some(ref doc) = s.document {
                let m = mode.as_deref().unwrap_or("sha256");
                return s.sign_manager.get_sign_origin_data(&doc.get_raw_data(), m);
            }
        }
        String::new()
    })
}

/// 设置签名结果
/// 对应原 OFD_Plugin.SetValueEx("SET_AIPSIGN_ORIDATA:...")
#[wasm_bindgen]
pub fn set_sign_result(cert_sn: &str, sign_data_b64: &str) -> bool {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            let result = s.sign_manager.set_sign_result(cert_sn, sign_data_b64);
            result.sign_result.is_some()
        } else {
            false
        }
    })
}

// ============================================================
// 视图控制 API
// ============================================================

/// 设置页面模式
#[wasm_bindgen]
pub fn set_page_mode(mode: &str) {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.page_mode = mode.to_string();
        }
    });
}

/// 设置视图类型
/// 对应原 OFD_Plugin.SetPageView
#[wasm_bindgen]
pub fn set_page_view(view_type: &str) {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.view_type = view_type.to_string();
        }
    });
}

/// 获取页面模式
#[wasm_bindgen]
pub fn get_page_mode() -> String {
    STATE.with(|state| {
        state
            .borrow()
            .as_ref()
            .map(|s| s.page_mode.clone())
            .unwrap_or_else(|| "single".to_string())
    })
}

/// 获取视图类型
#[wasm_bindgen]
pub fn get_view_type() -> String {
    STATE.with(|state| {
        state
            .borrow()
            .as_ref()
            .map(|s| s.view_type.clone())
            .unwrap_or_else(|| "fit_width".to_string())
    })
}

/// 设置工具栏可见性
#[wasm_bindgen]
pub fn set_toolbar_visible(visible: bool) {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.toolbar_visible = visible;
        }
    });
}

/// 设置滚动条可见性
#[wasm_bindgen]
pub fn set_scrollbar_visible(visible: bool) {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.scrollbar_visible = visible;
        }
    });
}

// ============================================================
// 自定义属性存取（对应原 SetValue / GetValueEx）
// ============================================================

/// 设置自定义属性
/// 对应原 OFD_Plugin.SetValue
#[wasm_bindgen]
pub fn set_value(key: &str, value: &str) {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.properties.insert(key.to_string(), value.to_string());
            console::log_1(&format!("DianjuReader-RS: SetValue {} = {}", key, value).into());
        }
    });
}

/// 获取自定义属性
/// 对应原 OFD_Plugin.GetValueEx
#[wasm_bindgen]
pub fn get_value(key: &str) -> String {
    STATE.with(|state| {
        let s = state.borrow();
        s.as_ref()
            .and_then(|s| s.properties.get(key).cloned())
            .unwrap_or_default()
    })
}

// ============================================================
// 关闭文档
// ============================================================

/// 关闭当前文档
/// 对应原 OFD_Plugin.closeFile / CloseDoc
#[wasm_bindgen]
pub fn close_document() {
    STATE.with(|state| {
        let mut s = state.borrow_mut();
        if let Some(ref mut s) = *s {
            s.document = None;
            s.doc_meta = None;
            s.current_page = 0;
            s.zoom = 1.0;
            s.seal_engine.clear();
            console::log_1(&"DianjuReader-RS: 文档已关闭".into());
        }
    });
}

// ============================================================
// 文本搜索
// ============================================================

/// 搜索文档中的文本关键词
#[wasm_bindgen]
pub fn search_text(keyword: &str) -> JsValue {
    STATE.with(|state| {
        let s = state.borrow();
        if let Some(ref s) = *s {
            if let Some(ref doc) = s.document {
                let results = doc.search_text(keyword);
                return JsValue::from_str(
                    &serde_json::to_string(&results).unwrap_or_else(|_| "[]".to_string()),
                );
            }
        }
        JsValue::from_str("[]")
    })
}

// ============================================================
// 页面渲染
// ============================================================

/// 获取文档的原始字节数据（用于重新保存等操作）
#[wasm_bindgen]
pub fn get_raw_document_data() -> Vec<u8> {
    STATE.with(|state| {
        let s = state.borrow();
        s.as_ref()
            .and_then(|s| s.document.as_ref())
            .map(|d| d.get_raw_data())
            .unwrap_or_default()
    })
}

/// 导出文档的签章信息 JSON
#[wasm_bindgen]
pub fn export_seal_info() -> JsValue {
    STATE.with(|state| {
        let s = state.borrow();
        if let Some(ref s) = *s {
            let seals: Vec<_> = s
                .seal_engine
                .get_all_seals()
                .into_iter()
                .map(|seal| serde_json::json!({
                    "id": seal.id,
                    "type": format!("{:?}", seal.seal_type),
                    "position": {
                        "page": seal.position.page,
                        "x": seal.position.x,
                        "y": seal.position.y,
                        "width": seal.position.width,
                        "height": seal.position.height,
                    },
                    "format": seal.image_format,
                    "keyword": seal.keyword,
                }))
                .collect();
            return JsValue::from_str(
                &serde_json::to_string(&seals).unwrap_or_else(|_| "[]".to_string()),
            );
        }
        JsValue::from_str("[]")
    })
}

// ============================================================
// 工具函数
// ============================================================

/// 获取版本号
#[wasm_bindgen]
pub fn get_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// 获取项目名称
#[wasm_bindgen]
pub fn get_name() -> String {
    "DianjuReader-RS (Rust WebAssembly)".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::*;

    wasm_bindgen_test_configure!(run_in_browser);

    #[test]
    fn test_version() {
        assert!(!get_version().is_empty());
    }

    #[wasm_bindgen_test]
    fn test_init() {
        init_application();
        assert!(is_initialized());
        destroy_application();
        assert!(!is_initialized());
    }
}
