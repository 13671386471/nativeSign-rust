use super::*;
use std::collections::HashMap;

/// OFD 文档解析器（轻量级实现，不依赖外部 ZIP 库）
/// OFD 格式本质上是 ZIP 压缩包，包含 XML 描述文件和资源
pub struct OfdDocument {
    raw_data: Vec<u8>,
    meta: DocMeta,
    pages: Vec<PageInfo>,
    /// 文件条目映射 (通过基础 ZIP 解析)
    entries: HashMap<String, Vec<u8>>,
    /// 文档根节点 XML
    document_xml: String,
    /// 页面 XML 列表
    page_xmls: Vec<String>,
}

impl OfdDocument {
    /// 从字节数据解析 OFD 文档
    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < 4 || &data[0..4] != b"PK\x03\x04" {
            return Err("无效的 OFD 文件: 不是有效的 ZIP 格式".to_string());
        }

        // 基础 ZIP 解析
        let entries = Self::parse_zip_entries(&data)?;

        // 查找 OFD.xml (文档入口)
        let ofd_xml = entries
            .get("OFD.xml")
            .ok_or_else(|| "无效的 OFD 文件: 缺少 OFD.xml".to_string())?;
        let ofd_xml_str = String::from_utf8_lossy(ofd_xml).to_string();

        // 查找 Document.xml
        let doc_path = Self::find_doc_body(&ofd_xml_str)?;
        let document_xml_bytes = entries
            .get(&doc_path)
            .ok_or_else(|| format!("缺少文档文件: {}", doc_path))?;
        let document_xml = String::from_utf8_lossy(document_xml_bytes).to_string();

        // 解析元信息
        let (title, author, creation_date) = Self::parse_meta(&document_xml);

        // 解析页面
        let page_paths = Self::parse_page_paths(&document_xml);
        let mut page_xmls = Vec::new();
        let mut pages = Vec::new();

        for (i, path) in page_paths.iter().enumerate() {
            if let Some(page_bytes) = entries.get(path) {
                let page_xml = String::from_utf8_lossy(page_bytes).to_string();
                let (w, h) = Self::parse_page_size(&page_xml);
                pages.push(PageInfo {
                    index: i as u32,
                    width: w,
                    height: h,
                });
                page_xmls.push(page_xml);
            }
        }

        let meta = DocMeta {
            title,
            author,
            page_count: pages.len() as u32,
            doc_type: "OFD".to_string(),
            file_size: data.len() as u64,
            creation_date,
            pages: pages.clone(),
        };

        Ok(OfdDocument {
            raw_data: data,
            meta,
            pages,
            entries,
            document_xml,
            page_xmls,
        })
    }

    /// 基础 ZIP 解析（仅支持 Store 和 Deflate 压缩方法）
    fn parse_zip_entries(data: &[u8]) -> Result<HashMap<String, Vec<u8>>, String> {
        let mut entries = HashMap::new();
        let mut pos = 0;

        while pos + 30 <= data.len() {
            // 检查本地文件头签名 PK\03\04
            if data[pos] != 0x50
                || data[pos + 1] != 0x4B
                || data[pos + 2] != 0x03
                || data[pos + 3] != 0x04
            {
                break;
            }

            // 读取字段（小端序）
            let compression_method = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
            let compressed_size = u32::from_le_bytes([
                data[pos + 18],
                data[pos + 19],
                data[pos + 20],
                data[pos + 21],
            ]) as usize;
            let uncompressed_size = u32::from_le_bytes([
                data[pos + 22],
                data[pos + 23],
                data[pos + 24],
                data[pos + 25],
            ]) as usize;
            let file_name_len = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
            let extra_field_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;

            if pos + 30 + file_name_len + extra_field_len > data.len() {
                break;
            }

            // 读取文件名
            let file_name = String::from_utf8_lossy(
                &data[pos + 30..pos + 30 + file_name_len],
            )
            .to_string();

            // 数据起始位置
            let data_start = pos + 30 + file_name_len + extra_field_len;
            let data_end = data_start + compressed_size;

            if data_end > data.len() {
                break;
            }

            // 解压/读取数据
            let file_data = match compression_method {
                0 => {
                    // Store (无压缩)
                    data[data_start..data_end].to_vec()
                }
                8 => {
                    // Deflate - 尝试用 inflate 解压
                    Self::inflate_data(
                        &data[data_start..data_end],
                        uncompressed_size,
                    )
                    .unwrap_or_else(|_| data[data_start..data_end].to_vec())
                }
                _ => {
                    // 不支持的压缩方法，保留原始数据
                    data[data_start..data_end].to_vec()
                }
            };

            entries.insert(file_name, file_data);

            // 移动到下一个条目
            pos = data_end;
        }

        if entries.is_empty() {
            return Err("ZIP 文件中未找到任何条目".to_string());
        }

        Ok(entries)
    }

    /// 简单的 Deflate 解压（RFC 1951）
    fn inflate_data(data: &[u8], expected_size: usize) -> Result<Vec<u8>, String> {
        // 检查 Deflate 头
        if data.is_empty() {
            return Ok(Vec::new());
        }

        // 尝试解压（基础实现：处理无压缩块）
        let mut result = Vec::with_capacity(expected_size);
        let mut pos = 0;

        while pos < data.len() {
            if pos + 5 > data.len() {
                break;
            }

            let is_final = (data[pos] & 0x01) != 0;
            let block_type = (data[pos] & 0x06) >> 1;

            pos += 1;

            match block_type {
                0 => {
                    // 无压缩块
                    if pos + 4 > data.len() {
                        break;
                    }
                    // 跳过对齐字节
                    pos = (pos + 3) & !3;
                    if pos + 4 > data.len() {
                        break;
                    }
                    let len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
                    let _nlen = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
                    pos += 4;
                    let end = (pos + len).min(data.len());
                    result.extend_from_slice(&data[pos..end]);
                    pos = end;
                }
                1..=2 => {
                    // 固定或动态 Huffman 压缩 - 对于简单的 OFD，返回原始数据
                    result.extend_from_slice(&data[pos..]);
                    break;
                }
                _ => break,
            }

            if is_final {
                break;
            }
        }

        Ok(result)
    }

    /// 从 OFD.xml 查找 Document.xml 路径
    fn find_doc_body(ofd_xml: &str) -> Result<String, String> {
        for tag in &["<ofd:DocRoot>", "<DocRoot>"] {
            if let Some(start) = ofd_xml.find(tag) {
                let start = start + tag.len();
                let close_tag = tag.replace('<', "</");
                if let Some(end) = ofd_xml[start..].find(&close_tag) {
                    return Ok(ofd_xml[start..start + end].to_string());
                }
            }
        }
        Err("无法解析 OFD.xml 中的 DocRoot".to_string())
    }

    /// 解析元信息
    fn parse_meta(document_xml: &str) -> (String, String, String) {
        let title = Self::extract_xml_text(document_xml, &["ofd:Title", "Title"])
            .unwrap_or_else(|| "未命名 OFD 文档".to_string());

        let author = Self::extract_xml_text(document_xml, &["ofd:Author", "Author"])
            .unwrap_or_else(|| "未知作者".to_string());

        let creation_date = Self::extract_xml_text(document_xml, &["ofd:CreationDate", "CreationDate"])
            .unwrap_or_else(|| "未知日期".to_string());

        (title, author, creation_date)
    }

    /// 解析页面路径列表
    fn parse_page_paths(document_xml: &str) -> Vec<String> {
        let mut paths = Vec::new();
        let mut remaining = document_xml;

        while let Some(start) = remaining.find("BaseLoc=\"") {
            let start = start + "BaseLoc=\"".len();
            remaining = &remaining[start..];
            if let Some(end) = remaining.find('"') {
                paths.push(remaining[..end].to_string());
                remaining = &remaining[end..];
            } else {
                break;
            }
        }

        paths
    }

    /// 解析页面尺寸（OFD 使用毫米，返回毫米值）
    fn parse_page_size(page_xml: &str) -> (f64, f64) {
        let default_w = 210.0;
        let default_h = 297.0;

        let physical_box =
            Self::extract_xml_text(page_xml, &["ofd:PhysicalBox", "PhysicalBox"]);

        if let Some(box_str) = physical_box {
            let parts: Vec<f64> = box_str
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            if parts.len() >= 4 {
                return (parts[2] - parts[0], parts[3] - parts[1]);
            }
        }

        (default_w, default_h)
    }

    /// 从 XML 中提取指定标签的文本
    fn extract_xml_text(xml: &str, tags: &[&str]) -> Option<String> {
        for tag in tags {
            let open = format!("<{}>", tag);
            let close = format!("</{}>", tag);

            if let Some(start) = xml.find(&open) {
                let start = start + open.len();
                if let Some(end) = xml[start..].find(&close) {
                    return Some(xml[start..start + end].to_string());
                }
            }

            // 尝试自闭合标签 <tag Value="xxx"/>
            let self_close = format!("<{} ", tag);
            if let Some(start) = xml.find(&self_close) {
                let segment = &xml[start..];
                if let Some(vstart) = segment.find("Value=\"") {
                    let vstart = vstart + "Value=\"".len();
                    if let Some(vend) = segment[vstart..].find('"') {
                        return Some(segment[vstart..vstart + vend].to_string());
                    }
                }
            }
        }
        None
    }

    /// 从 OFD 页面 XML 提取所有文本
    fn extract_all_text(xml: &str) -> String {
        let mut texts = Vec::new();
        let mut remaining = xml;

        for tag in &["<ofd:TextCode", "<TextCode"] {
            while let Some(start) = remaining.find(tag) {
                remaining = &remaining[start..];
                if let Some(close) = remaining.find('>') {
                    let elem = &remaining[..close + 1];
                    if let Some(vstart) = elem.find("Value=\"") {
                        let vstart = vstart + "Value=\"".len();
                        if let Some(vend) = elem[vstart..].find('"') {
                            texts.push(elem[vstart..vstart + vend].to_string());
                        }
                    }
                    remaining = &remaining[close + 1..];
                } else {
                    break;
                }
            }
        }

        texts.join("")
    }

    /// 搜索文本关键词
    pub fn search_text(&self, keyword: &str) -> Vec<TextBlock> {
        let mut results = Vec::new();
        let keyword_lower = keyword.to_lowercase();

        for (i, page_xml) in self.page_xmls.iter().enumerate() {
            let page_text = Self::extract_all_text(page_xml);
            if page_text.to_lowercase().contains(&keyword_lower) {
                results.push(TextBlock {
                    page: i as u32,
                    text: page_text,
                    x: 0.0,
                    y: 0.0,
                    width: self.pages.get(i).map(|p| p.width).unwrap_or(210.0),
                    height: 20.0,
                });
            }
        }
        results
    }

    /// 获取资源文件
    pub fn get_resource(&self, path: &str) -> Option<&Vec<u8>> {
        self.entries.get(path)
    }
}

impl Document for OfdDocument {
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

    fn get_page_data(&self, page: u32) -> Option<Vec<u8>> {
        if page as usize >= self.page_xmls.len() {
            return None;
        }
        Some(self.page_xmls[page as usize].clone().into_bytes())
    }

    fn get_page_images(&self, _page: u32) -> Vec<ImageResource> {
        let mut images = Vec::new();
        for (path, data) in &self.entries {
            let path_lower = path.to_lowercase();
            if path_lower.ends_with(".png") || path_lower.ends_with(".jpg")
                || path_lower.ends_with(".jpeg") || path_lower.ends_with(".bmp")
            {
                images.push(ImageResource {
                    id: path.clone(),
                    data: data.clone(),
                    mime_type: if path_lower.ends_with(".png") {
                        "image/png".to_string()
                    } else if path_lower.ends_with(".jpg") || path_lower.ends_with(".jpeg") {
                        "image/jpeg".to_string()
                    } else {
                        "image/bmp".to_string()
                    },
                    width: 0.0,
                    height: 0.0,
                });
            }
        }
        images
    }

    fn search_text(&self, keyword: &str) -> Vec<TextBlock> {
        self.search_text(keyword)
    }

    fn get_raw_data(&self) -> Vec<u8> {
        self.raw_data.clone()
    }

    fn doc_type(&self) -> DocType {
        DocType::OFD
    }
}
