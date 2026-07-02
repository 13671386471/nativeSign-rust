use super::*;
use std::collections::HashMap;

/// 签章引擎 - 管理所有签章的添加、删除、查询
pub struct SealEngine {
    /// 存储所有签章数据
    seals: HashMap<String, SealData>,
    /// 签章计数器（用于生成唯一 ID）
    counter: u64,
    /// 当前签章模式
    mode: SealMode,
    /// 是否单章模式
    single_mode: bool,
}

impl SealEngine {
    pub fn new() -> Self {
        SealEngine {
            seals: HashMap::new(),
            counter: 0,
            mode: SealMode::ExternalSign,
            single_mode: true,
        }
    }

    /// 设置签章模式
    pub fn set_mode(&mut self, mode: SealMode) {
        self.mode = mode;
    }

    /// 获取签章模式
    pub fn get_mode(&self) -> SealMode {
        self.mode
    }

    /// 设置单章模式
    pub fn set_single_mode(&mut self, single: bool) {
        self.single_mode = single;
        if single {
            // 单章模式：清除所有已有签章
            self.seals.clear();
        }
    }

    /// 添加签章
    pub fn add_seal(&mut self, mut seal: SealData) -> String {
        // 单章模式：清除已有签章
        if self.single_mode {
            self.seals.clear();
        }

        self.counter += 1;
        let id = format!("seal_{}", self.counter);
        seal.id = id.clone();

        self.seals.insert(id.clone(), seal);
        id
    }

    /// 删除签章
    pub fn remove_seal(&mut self, seal_id: &str) -> Result<(), String> {
        if self.seals.remove(seal_id).is_some() {
            Ok(())
        } else {
            Err(format!("签章 {} 不存在", seal_id))
        }
    }

    /// 获取签章
    pub fn get_seal(&self, seal_id: &str) -> Option<&SealData> {
        self.seals.get(seal_id)
    }

    /// 获取指定页面的所有签章
    pub fn get_page_seals(&self, page: u32) -> Vec<&SealData> {
        self.seals
            .values()
            .filter(|s| s.position.page == page)
            .collect()
    }

    /// 获取所有签章列表
    pub fn get_all_seals(&self) -> Vec<&SealData> {
        self.seals.values().collect()
    }

    /// 获取签章列表（前端展示用）
    pub fn get_seal_list(&self) -> Vec<SealListItem> {
        self.seals
            .values()
            .map(|s| SealListItem {
                id: s.id.clone(),
                seal_type: match s.seal_type {
                    SealType::Position => "position".to_string(),
                    SealType::Keyword => "keyword".to_string(),
                    SealType::CrossPage => "cross_page".to_string(),
                },
                page: s.position.page,
                x: s.position.x,
                y: s.position.y,
                width: s.position.width,
                height: s.position.height,
            })
            .collect()
    }

    /// 获取签章数量
    pub fn seal_count(&self) -> usize {
        self.seals.len()
    }

    /// 清除所有签章
    pub fn clear(&mut self) {
        self.seals.clear();
    }

    /// 检查是否允许添加签章（单章模式下不允许超过1个）
    pub fn can_add_seal(&self) -> bool {
        !self.single_mode || self.seals.is_empty()
    }
}

impl Default for SealEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_remove_seal() {
        let mut engine = SealEngine::new();
        engine.set_single_mode(false);

        let seal = SealData {
            id: String::new(),
            seal_type: SealType::Position,
            position: SealPosition {
                page: 0,
                x: 100.0,
                y: 200.0,
                width: 80.0,
                height: 80.0,
            },
            image_data: vec![1, 2, 3],
            image_format: "png".to_string(),
            keyword: None,
            cross_page_range: None,
            metadata: serde_json::json!({}),
        };

        let id = engine.add_seal(seal);
        assert_eq!(engine.seal_count(), 1);

        engine.remove_seal(&id).unwrap();
        assert_eq!(engine.seal_count(), 0);
    }

    #[test]
    fn test_single_mode() {
        let mut engine = SealEngine::new();
        engine.set_single_mode(true);

        let seal1 = SealData {
            id: String::new(),
            seal_type: SealType::Position,
            position: SealPosition { page: 0, x: 0.0, y: 0.0, width: 10.0, height: 10.0 },
            image_data: vec![1],
            image_format: "png".to_string(),
            keyword: None,
            cross_page_range: None,
            metadata: serde_json::json!({}),
        };

        engine.add_seal(seal1);
        assert_eq!(engine.seal_count(), 1);

        let seal2 = SealData {
            id: String::new(),
            seal_type: SealType::Position,
            position: SealPosition { page: 0, x: 1.0, y: 1.0, width: 10.0, height: 10.0 },
            image_data: vec![2],
            image_format: "png".to_string(),
            keyword: None,
            cross_page_range: None,
            metadata: serde_json::json!({}),
        };
        engine.add_seal(seal2);
        assert_eq!(engine.seal_count(), 1); // 单章模式覆盖
    }
}
