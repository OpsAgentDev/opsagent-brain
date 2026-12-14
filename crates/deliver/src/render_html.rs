//! Weekly email HTML. Askama autoescapes every interpolation in `.html` templates.
use askama::Template;

use crate::model::{severity_label, Item, Weekly};
use crate::render_text::{backups_words, severity_counts, signed, signed_usd, usd};
use opsagent_core::finding::Severity;

const BAD: &str = "#dc2626";
const WARN: &str = "#d97706";
const OK: &str = "#059669";
const TEXT: &str = "#1f2937";

#[derive(Template)]
#[template(path = "weekly.html")]
struct WeeklyHtml<'a> {
    w: &'a Weekly,
    preheader: String,
    unsubscribe_url: &'a Option<String>,
}

impl WeeklyHtml<'_> {
    fn inventory(&self) -> String {
        severity_counts(&self.w.inventory)
    }
    /// The header's period: "week ending 18 October 2026".
    fn week_ending(&self) -> String {
        self.w.week_ending.format("%-d %B %Y").to_string()
    }
    /// The spend row; "not tracked yet" until the scan persists spend, never $0.00.
    fn spend(&self) -> String {
        match &self.w.spend {
            Some(s) => format!(
                "{} this week vs {} last week ({})",
                usd(&s.this_week_usd),
                usd(&s.last_week_usd),
                signed_usd(&s.delta_usd)
            ),
            None => "not tracked yet".into(),
        }
    }
    fn spend_color(&self) -> &'static str {
        match &self.w.spend {
            Some(s) if s.delta_usd > 0.0 => WARN,
            _ => TEXT,
        }
    }
    fn anomaly(&self, day: &chrono::NaiveDate, amount: &f64, baseline: &f64) -> String {
        format!("{day}: {} vs baseline {}", usd(amount), usd(baseline))
    }
    fn cost_action(&self) -> String {
        match &self.w.recommended_cost_action {
            Some(a) => format!("{} (saves {}/month)", a.title, usd(&a.savings_monthly_usd)),
            None => "None this week".into(),
        }
    }
    fn posture(&self) -> Option<String> {
        match (self.w.posture.score, self.w.posture.delta) {
            (Some(s), Some(d)) => Some(format!("{s} ({})", signed(&d))),
            (s, _) => s.map(|s| s.to_string()),
        }
    }
    fn posture_color(&self) -> &'static str {
        match self.w.posture.delta {
            Some(d) if d < 0.0 => BAD,
            Some(d) if d > 0.0 => OK,
            _ => TEXT,
        }
    }
    /// (name, "N open (M new, K resolved this week)", colour) per security check with a row.
    fn check_rows(&self) -> Vec<(&str, String, &'static str)> {
        self.w
            .checks
            .iter()
            .map(|c| {
                let color = match c.worst {
                    Some(Severity::Critical | Severity::High) => BAD,
                    Some(Severity::Medium) => WARN,
                    _ => TEXT,
                };
                (
                    c.name.as_str(),
                    format!(
                        "{} open ({} new, {} resolved this week)",
                        c.open, c.opened, c.resolved
                    ),
                    color,
                )
            })
            .collect()
    }
    fn backups(&self) -> String {
        backups_words(&self.w.backups)
    }
    fn backups_color(&self) -> &'static str {
        if self.w.backups.open_issues > 0 {
            WARN
        } else {
            TEXT
        }
    }
    /// The untagged spend row; "not tracked yet" until it is measured.
    fn untagged(&self) -> String {
        match self.w.untagged_spend_pct {
            Some(p) => format!("{p:.1}%"),
            None => "not tracked yet".into(),
        }
    }
    /// The line under "Awaiting your decision" when the list is capped: the rest are on the
    /// dashboard, and without it a capped list reads as all of them.
    fn hidden_items(&self) -> Option<String> {
        let total = (self.w.inventory.critical + self.w.inventory.high) as usize;
        let shown = self.w.awaiting_decision.len();
        (total > shown).then(|| {
            let more = total - shown;
            match self.w.link.is_some() {
                true => format!("and {more} more open; see the dashboard"),
                false => format!("and {more} more open"),
            }
        })
    }
    /// (severity label, colour, title) per item.
    fn item_rows(&self, items: &[Item]) -> Vec<(&'static str, &'static str, String)> {
        items
            .iter()
            .map(|i| {
                let color = match i.severity {
                    Severity::Critical | Severity::High => BAD,
                    Severity::Medium => WARN,
                    _ => "#6b7280",
                };
                (severity_label(i.severity), color, i.title.clone())
            })
            .collect()
    }
}

pub fn render_html(w: &Weekly) -> String {
    // shortcut: render only fails on a template Display error, which our types never raise.
    WeeklyHtml {
        w,
        preheader: format!("Weekly report for {}", w.connection_name),
        unsubscribe_url: &w.unsubscribe_url,
    }
    .render()
    .unwrap_or_default()
}
