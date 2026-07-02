use wasm_bindgen::prelude::*;
use web_sys::{CanvasRenderingContext2d, HtmlImageElement};

/// 页面渲染器 - 将文档页面渲染到 HTML Canvas
#[allow(dead_code)]
pub struct PageRenderer;

impl PageRenderer {
    /// 渲染文档到 Canvas
    #[allow(dead_code)]
    pub fn render_to_canvas(
        ctx: &CanvasRenderingContext2d,
        page_width: f64,
        page_height: f64,
        zoom: f64,
    ) {
        // 清空画布
        ctx.clear_rect(0.0, 0.0, page_width * zoom, page_height * zoom);

        // 设置白色背景
        let _ = ctx.set_fill_style_str("#ffffff");
        ctx.fill_rect(0.0, 0.0, page_width * zoom, page_height * zoom);

        // 应用缩放
        let _ = ctx.scale(zoom, zoom);
    }

    /// 渲染文本到 Canvas
    #[allow(dead_code)]
    pub fn render_text(
        ctx: &CanvasRenderingContext2d,
        text: &str,
        x: f64,
        y: f64,
        font_size: f64,
        color: &str,
    ) {
        ctx.save();
        let _ = ctx.set_font(&format!("{}px sans-serif", font_size));
        let _ = ctx.set_fill_style_str(color);
        let _ = ctx.fill_text(text, x, y);
        ctx.restore();
    }

    /// 渲染图片到 Canvas
    #[allow(dead_code)]
    pub fn render_image(
        ctx: &CanvasRenderingContext2d,
        img: &HtmlImageElement,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
    ) {
        let _ = ctx.draw_image_with_html_image_element_and_dw_and_dh(
            img, x, y, width, height,
        );
    }

    /// 渲染签章（印章图片）到 Canvas
    #[allow(dead_code)]
    pub fn render_seal(
        ctx: &CanvasRenderingContext2d,
        img: &HtmlImageElement,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        opacity: f64,
    ) {
        ctx.save();
        let _ = ctx.set_global_alpha(opacity);
        let _ = ctx.draw_image_with_html_image_element_and_dw_and_dh(
            img, x, y, width, height,
        );
        ctx.restore();
    }

    /// 渲染页面边框
    #[allow(dead_code)]
    pub fn render_border(ctx: &CanvasRenderingContext2d, width: f64, height: f64, zoom: f64) {
        ctx.save();
        let _ = ctx.set_stroke_style_str("#cccccc");
        let _ = ctx.set_line_width(1.0);
        ctx.stroke_rect(0.0, 0.0, width * zoom, height * zoom);
        ctx.restore();
    }

    /// 渲染加载动画
    #[allow(dead_code)]
    pub fn render_loading(ctx: &CanvasRenderingContext2d, width: f64, height: f64) {
        ctx.save();
        let _ = ctx.set_fill_style_str("#f0f0f0");
        ctx.fill_rect(0.0, 0.0, width, height);
        let _ = ctx.set_font("16px sans-serif");
        let _ = ctx.set_fill_style_str("#999999");
        let _ = ctx.set_text_align("center");
        let _ = ctx.fill_text("加载中...", width / 2.0, height / 2.0);
        ctx.restore();
    }
}
