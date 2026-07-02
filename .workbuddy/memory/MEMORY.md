# Dianju-Reader-RS 项目笔记

## 2026-07-02

### PDF 签章下载 ObjStm 问题修复（第三次）

**问题**: WPS 打开盖章后的 PDF 没有签名数据

**原因**:
- `signPDFWithCertEnhanced` 混合了两种签名方式
- 先用 pdf-lib 创建签名字段，又调用 `signPDFWithCert` 再创建一次
- 对象编号冲突导致签名无效

**修复方案**:
1. `signPDFWithCertEnhanced` 现在**只负责**将 ObjStm PDF 转换为传统格式
2. **不创建**任何签名字段
3. 转换后提取页面对象编号
4. 调用 `signPDFWithCert` 让它**完全控制**签名字段的创建
5. 添加 `forceTraditional` 参数，避免递归调用

**关键代码位置**:
- `signPDFWithCertEnhanced`: ~2317-2374 行
- `signPDFWithCert` 入口检测: ~2386-2392 行
- `extractPageObjNums`: ~2142-2169 行

## 2026-07-02 下午

### 之前的修复记录

详见上方最新的修复方案
