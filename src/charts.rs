//! Live sparklines (CPU, memory, network) for the SSH remote-monitoring strip,
//! plus the /proc parsers that feed them.

use crate::theme;
use egui::{pos2, vec2, RichText, Sense, Shape, Stroke};
use std::collections::VecDeque;
use std::time::Instant;

pub const HISTORY: usize = 60;

// ------------------------------------------------------------------ /proc parsing

/// `cpu  user nice system idle iowait irq softirq steal ...` → (total, idle+iowait) jiffies
pub fn parse_cpu(stat_line: &str) -> Option<(u64, u64)> {
    let mut it = stat_line.split_whitespace();
    if it.next()? != "cpu" {
        return None;
    }
    let v: Vec<u64> = it.take(8).filter_map(|x| x.parse().ok()).collect();
    if v.len() < 4 {
        return None;
    }
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    Some((v.iter().sum(), idle))
}

/// /proc/net/dev → total (rx bytes, tx bytes) over all interfaces except loopback
pub fn parse_net_dev(text: &str) -> (u64, u64) {
    let mut rx = 0;
    let mut tx = 0;
    for l in text.lines() {
        let Some((iface, rest)) = l.split_once(':') else { continue };
        if iface.trim() == "lo" {
            continue;
        }
        let v: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if v.len() >= 9 {
            rx += v[0];
            tx += v[8];
        }
    }
    (rx, tx)
}

// ------------------------------------------------------------------ history

#[derive(Clone, Copy)]
pub struct Counters {
    pub cpu_total: u64,
    pub cpu_idle: u64,
    pub rx: u64,
    pub tx: u64,
    pub at: Instant,
}

#[derive(Clone, Default)]
pub struct History {
    pub cpu: VecDeque<f32>,
    pub mem: VecDeque<f32>,
    pub rx: VecDeque<f32>,
    pub tx: VecDeque<f32>,
    pub mem_used_kib: u64,
    pub mem_total_kib: u64,
    prev: Option<Counters>,
}

fn push(q: &mut VecDeque<f32>, v: f32) {
    if q.len() == HISTORY {
        q.pop_front();
    }
    q.push_back(v);
}

impl History {
    /// Add one sample; CPU % and network rates come from the delta to the previous sample.
    pub fn sample(&mut self, c: Counters, mem: Option<(u64, u64)>) {
        if let Some((used, total)) = mem.filter(|(_, t)| *t > 0) {
            self.mem_used_kib = used;
            self.mem_total_kib = total;
            push(&mut self.mem, used as f32 * 100.0 / total as f32);
        }
        if let Some(p) = self.prev {
            let dt = c.at.duration_since(p.at).as_secs_f32().max(0.05);
            let total = c.cpu_total.saturating_sub(p.cpu_total);
            let idle = c.cpu_idle.saturating_sub(p.cpu_idle);
            if total > 0 {
                push(&mut self.cpu, (total.saturating_sub(idle)) as f32 * 100.0 / total as f32);
            }
            push(&mut self.rx, c.rx.saturating_sub(p.rx) as f32 / dt);
            push(&mut self.tx, c.tx.saturating_sub(p.tx) as f32 / dt);
        }
        self.prev = Some(c);
    }
}

// ------------------------------------------------------------------ drawing

/// Bytes per second as network speed, in megabits like link speeds are quoted.
pub fn rate(bytes_per_s: f32) -> String {
    let mbps = bytes_per_s.max(0.0) * 8.0 / 1_000_000.0;
    if mbps < 10.0 {
        format!("{mbps:.2} Mbps")
    } else {
        format!("{mbps:.0} Mbps")
    }
}

/// One labelled sparkline: muted label, chart, value in primary text.
/// `max` = fixed top of scale (e.g. 100 for %); None = auto-scale to the data.
/// `every_s` = seconds between samples (for the tooltip's "N s ago").
pub fn sparkline(ui: &mut egui::Ui, label: &str, values: &VecDeque<f32>, max: Option<f32>, value: String, fmt: fn(f32) -> String, every_s: u32) {
    ui.label(RichText::new(label).small().color(theme::TEXT_DIM));
    let (rect, resp) = ui.allocate_exact_size(vec2(56.0, 14.0), Sense::hover());
    let p = ui.painter_at(rect.expand(1.0));
    p.rect_filled(rect, 2.0, theme::PANEL_LIGHT);
    let top = max.unwrap_or_else(|| values.iter().cloned().fold(1024.0, f32::max) * 1.15);
    if values.len() >= 2 && top > 0.0 {
        let step = rect.width() / (HISTORY - 1) as f32;
        let x0 = rect.right() - step * (values.len() - 1) as f32;
        let pts: Vec<_> = values
            .iter()
            .enumerate()
            .map(|(i, v)| pos2(x0 + i as f32 * step, rect.bottom() - (v / top).clamp(0.0, 1.0) * (rect.height() - 1.5)))
            .collect();
        // area: one convex quad per segment, anchored to the baseline
        let fill = theme::ACCENT.gamma_multiply(0.22);
        for w in pts.windows(2) {
            p.add(Shape::convex_polygon(
                vec![w[0], w[1], pos2(w[1].x, rect.bottom()), pos2(w[0].x, rect.bottom())],
                fill,
                Stroke::NONE,
            ));
        }
        p.add(Shape::line(pts.clone(), Stroke::new(1.5_f32, theme::ACCENT)));
        if let Some(last) = pts.last() {
            p.circle_filled(*last, 1.8, theme::ACCENT);
        }
        if resp.hovered() {
            // crosshair at the hovered sample
            if let Some(hp) = resp.hover_pos() {
                let i = (((hp.x - x0) / step).round().max(0.0) as usize).min(pts.len() - 1);
                p.vline(pts[i].x, rect.y_range(), Stroke::new(1.0_f32, theme::TEXT_DIM));
                p.circle_filled(pts[i], 2.5, theme::ACCENT);
                let (cur, min, mx) = (values[i], values.iter().cloned().fold(f32::MAX, f32::min), values.iter().cloned().fold(0.0, f32::max));
                let ago = values.len() - 1 - i;
                resp.on_hover_ui_at_pointer(|ui| {
                    ui.label(RichText::new(label).strong());
                    let secs = ago as u32 * every_s;
                    ui.label(format!("{} · {}", fmt(cur), if ago == 0 { "now".into() } else { format!("{secs} s ago") }));
                    ui.label(
                        RichText::new(format!("min {} · max {} (last {} s)", fmt(min), fmt(mx), (values.len() as u32 - 1) * every_s))
                            .small()
                            .color(theme::TEXT_DIM),
                    );
                });
            }
        }
    } else {
        resp.on_hover_text(format!("{label}: collecting data…"));
    }
    ui.label(RichText::new(value).small().color(theme::TEXT));
}

/// CPU / RAM / ↓ / ↑ sparklines for one history.
pub fn stat_charts(ui: &mut egui::Ui, h: &History, every_s: u32) {
    let pct = |v: f32| format!("{v:.0}%");
    let last = |q: &VecDeque<f32>| q.back().copied();
    sparkline(ui, "CPU", &h.cpu, Some(100.0), last(&h.cpu).map(pct).unwrap_or_else(|| "…".into()), pct, every_s);
    let mem = if h.mem_total_kib > 0 {
        format!("{:.1}/{:.1} GB", h.mem_used_kib as f32 / 1048576.0, h.mem_total_kib as f32 / 1048576.0)
    } else {
        "…".into()
    };
    sparkline(ui, "RAM", &h.mem, Some(100.0), mem, pct, every_s);
    sparkline(ui, "↓", &h.rx, None, last(&h.rx).map(rate).unwrap_or_else(|| "…".into()), rate, every_s);
    sparkline(ui, "↑", &h.tx, None, last(&h.tx).map(rate).unwrap_or_else(|| "…".into()), rate, every_s);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rates_read_in_megabits() {
        assert_eq!(rate(125_000.0), "1.00 Mbps");
        assert_eq!(rate(0.0), "0.00 Mbps");
        assert_eq!(rate(12_500_000.0), "100 Mbps");
        assert_eq!(rate(-5.0), "0.00 Mbps");
    }

    #[test]
    fn parses_proc_files() {
        assert_eq!(parse_cpu("cpu  100 0 50 800 50 0 0 0 0 0"), Some((1000, 850)));
        assert_eq!(parse_cpu("cpu0 1 2 3 4"), None);
        let net = "Inter-|   Receive\n face |bytes packets\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n wlan0: 5 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(net), (1005, 2007));
    }

    #[test]
    fn history_computes_rates_from_deltas() {
        let t0 = Instant::now();
        let mut h = History::default();
        h.sample(Counters { cpu_total: 1000, cpu_idle: 800, rx: 0, tx: 0, at: t0 }, Some((4, 16)));
        assert!(h.cpu.is_empty(), "first sample has no delta yet");
        h.sample(Counters { cpu_total: 1100, cpu_idle: 850, rx: 2048, tx: 1024, at: t0 + Duration::from_secs(2) }, Some((8, 16)));
        assert_eq!(h.cpu.back().copied(), Some(50.0));
        assert_eq!(h.rx.back().copied(), Some(1024.0));
        assert_eq!(h.tx.back().copied(), Some(512.0));
        assert_eq!(h.mem.back().copied(), Some(50.0));
        for i in 0..100 {
            h.sample(Counters { cpu_total: 2000 + i * 10, cpu_idle: 900, rx: 0, tx: 0, at: t0 + Duration::from_secs(3 + i) }, None);
        }
        assert_eq!(h.cpu.len(), HISTORY, "history is capped");
    }
}
