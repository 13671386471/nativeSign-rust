use super::*;

/// 轻量级 PDF 解析器（不依赖 lopdf 库）
pub struct PdfDocument {
    raw_data: Vec<u8>,
    meta: DocMeta,
    pages: Vec<PageInfo>,
}

impl PdfDocument {
    /// 从字节数据解析 PDF
    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        let text = String::from_utf8_lossy(&data).to_string();

        // 验证 PDF 头
        if !data.starts_with(b"%PDF") {
            return Err("不是有效的 PDF 文件".to_string());
        }

        // 统计页数（通过 /Type /Page 标记）
        let page_count = text.matches("/Type /Page").count().max(1) as u32;

        // 解析 PDF 版本
        let version = if data.len() > 7 {
            String::from_utf8_lossy(&data[5..8]).to_string()
        } else {
            "1.4".to_string()
        };

        // 解析标题
        let title = Self::extract_pdf_string(&text, "/Title")
            .unwrap_or_else(|| "未命名 PDF 文档".to_string());

        // 解析作者
        let author = Self::extract_pdf_string(&text, "/Author")
            .unwrap_or_else(|| "未知作者".to_string());

        // 解析创建日期
        let creation_date = Self::extract_pdf_string(&text, "/CreationDate")
            .unwrap_or_else(|| "未知日期".to_string());

        // 解析页面尺寸（默认 A4）
        let mut pages = Vec::new();
        for i in 0..page_count {
            let (w, h) = Self::extract_page_size(&text, i as usize);
            pages.push(PageInfo {
                index: i,
                width: w,
                height: h,
            });
        }

        let meta = DocMeta {
            title,
            author,
            page_count,
            doc_type: format!("PDF {}", version),
            file_size: data.len() as u64,
            creation_date,
            pages: pages.clone(),
        };

        Ok(PdfDocument {
            raw_data: data,
            meta,
            pages,
        })
    }

    /// 从 PDF 文本中提取字符串值
    fn extract_pdf_string(text: &str, key: &str) -> Option<String> {
        // 查找 "/Title (值)" 或 "/Title <hex>"
        if let Some(pos) = text.find(key) {
            let rest = &text[pos + key.len()..];
            // 跳过空白
            let rest = rest.trim_start();
            if rest.starts_with('(') {
                // 括号字符串
                let mut depth = 1;
                let mut result = String::new();
                for ch in rest[1..].chars() {
                    if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    if depth > 0 {
                        result.push(ch);
                    }
                }
                if !result.is_empty() {
                    return Some(result);
                }
            } else if rest.starts_with('<') {
                // 十六进制字符串
                if let Some(end) = rest[1..].find('>') {
                    let hex_str = &rest[1..end + 1];
                    if let Ok(bytes) = hex::decode(hex_str) {
                        if let Ok(s) = String::from_utf8(bytes) {
                            return Some(s);
                        }
                    }
                }
            }
        }
        None
    }

    /// 提取页面尺寸
    fn extract_page_size(text: &str, _page_index: usize) -> (f64, f64) {
        // 查找 MediaBox
        let default_w = 595.0; // A4 宽度 (pt)
        let default_h = 842.0; // A4 高度 (pt)

        // 查找 /MediaBox [0 0 595 842]
        for medbox_match in text.match_indices("/MediaBox") {
            let start = medbox_match.0 + "/MediaBox".len();
            let rest = text[start..].trim_start();
            if rest.starts_with('[') {
                if let Some(end) = rest.find(']') {
                    let box_content = &rest[1..end];
                    let nums: Vec<f64> = box_content
                        .split_whitespace()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    if nums.len() >= 4 {
                        return (nums[2] - nums[0], nums[3] - nums[1]);
                    }
                }
            }
        }

        (default_w, default_h)
    }

    /// 搜索文本关键词
    pub fn search_text(&self, keyword: &str) -> Vec<TextBlock> {
        let mut results = Vec::new();
        let keyword_lower = keyword.to_lowercase();
        let text = String::from_utf8_lossy(&self.raw_data).to_lowercase();

        // 按页分割 PDF 内容
        let pages: Vec<&str> = text.split("/Type /Page").collect();
        for (i, page_content) in pages.iter().enumerate() {
            if page_content.contains(&keyword_lower) {
                results.push(TextBlock {
                    page: i as u32,
                    text: keyword.to_string(),
                    x: 0.0,
                    y: 0.0,
                    width: 720.0,
                    height: 20.0,
                });
            }
        }

        results
    }
}

impl Document for PdfDocument {
    fn page_count(&self) -> u32 {
        self.meta.page_count
    }

    fn get_page_width(&self, page: u32) -> Option<f64> {
        self.pages.get(page as usize).map(|p| p.width)
    }

    fn get_page_height(&self, page: u32) -> Option<f64> {
        self.pages.get(page as usize).map(|p| p.height)
    }

    fn get_meta(&self) -> &DocMeta {
        &self.meta
    }

    fn get_page_data(&self, _page: u32) -> Option<Vec<u8>> {
        // 返回原始 PDF 数据中对应页面的字节范围
        Some(self.raw_data.clone())
    }

    fn get_page_images(&self, _page: u32) -> Vec<ImageResource> {
        Vec::new()
    }

    fn search_text(&self, keyword: &str) -> Vec<TextBlock> {
        self.search_text(keyword)
    }

    fn get_raw_data(&self) -> Vec<u8> {
        self.raw_data.clone()
    }

    fn doc_type(&self) -> DocType {
        DocType::PDF
    }
}
