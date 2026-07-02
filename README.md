```
dianju-reader-rs/
├── src/
│   ├── lib.rs                 # 🚀 主入口 - WASM 暴露的 API
│   ├── document/              # 📄 文档解析模块
│   │   ├── mod.rs            # 文档 Trait 定义
│   │   ├── ofd.rs            # OFD 格式解析器
│   │   └── pdf.rs            # PDF 格式解析器
│   ├── seal/                  # 🔏 签章模块
│   │   ├── mod.rs            # 签章数据结构
│   │   ├── engine.rs          # 签章引擎
│   │   └── signer.rs          # 签名器
│   ├── crypto/                # 🔐 加密模块
│   │   ├── mod.rs
│   │   ├── sm2.rs            # SM2/SM3 国密算法实现
│   │   └── cms.rs            # CMS 签名格式
│   └── render/                # 🎨 渲染模块
│       └── mod.rs
├── pkg/                       # 📦 WASM 编译产物
│   └── dianju_reader_rs.js    # JS 胶水代码
└── Cargo.toml                 # Rust 项目配置
```