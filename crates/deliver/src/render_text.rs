//! Slack mrkdwn for the briefing and the Slack weekly, plain text for the email weekly.
//! Titles only, never evidence.
use opsagent_core::connection::ConnectionStatus;

use crate::model::{
    period_label, severity_label, BackupStatus, Briefing, DailyCounts, Health, Item,
    SeverityCounts, SpendSection, Weekly,
};

/// Slack's limit is ~4,000; keep headroom. Measured in bytes, which is stricter than chars.
pub const SLACK_MAX: usize = 3_900;
/// Per title or reason, after escaping.
const ITEM_MAX: usize = 200;

pub trait RenderText {
    fn render_text(&self) -> String;
}

pub fn render_text<T: RenderText>(doc: &T) -> String {
    doc.render_text()
}

impl RenderText for Briefing {
    fn render_text(&self) -> String {
        match self {
            Briefing::FirstScan { counts, top, link } => {
                let text = |top: &[(Item, String)]| {
                    format!(
                        "*OpsAgent first scan complete.* Open findings: {}.\n{}<{link}|See every finding on the dashboard>",
                        severity_counts(counts),
                        top_lines(top)
                    )
                };
                // Over the limit: name fewer findings.
                let n = (0..=top.len())
                    .rev()
                    .find(|n| text(&top[..*n]).len() <= SLACK_MAX)
                    .unwrap_or(0);
                hard_cap(text(&top[..n]))
            }
            Briefing::Daily {
                new_critical_high,
                escalated,
                resolved_critical,
                health,
                counts,
                top,
                link,
            } => {
                let mut sections = [
                    (
                        "New critical and high",
                        new_critical_high.iter().collect(),
                        counts.new_critical_high,
                    ),
                    ("Escalated", escalated.iter().collect(), counts.escalated),
                    (
                        "Resolved critical",
                        resolved_critical.iter().collect(),
                        counts.resolved_critical,
                    ),
                ];
                let health = health.as_ref().map(health_line);
                let mut top = &top[..];
                loop {
                    let t = daily(&sections, health.as_deref(), counts, top, link);
                    if t.len() <= SLACK_MAX {
                        return t;
                    }
                    // Over the limit: name fewer top findings, then drop from the end of the
                    // last non-empty list.
                    if let Some((_, rest)) = top.split_last() {
                        top = rest;
                        continue;
                    }
                    let Some(last) = sections.iter_mut().rev().find(|s| !s.1.is_empty()) else {
                        return hard_cap(t);
                    };
                    last.1.pop();
                }
            }
        }
    }
}

type Section<'a> = (&'static str, Vec<&'a Item>, usize);

/// One line per top finding, its title linking to the finding.
fn top_lines(top: &[(Item, String)]) -> String {
    if top.is_empty() {
        return String::new();
    }
    let mut out = String::from("*Top open findings*\n");
    for (i, url) in top {
        out += &format!(
            "• {}: <{url}|{}>\n",
            capitalised(severity_label(i.severity)),
            slack_item(&i.title).replace('|', "/")
        );
    }
    out
}

fn daily(
    sections: &[Section; 3],
    health: Option<&str>,
    counts: &DailyCounts,
    top: &[(Item, String)],
    link: &str,
) -> String {
    let mut out = String::from("*OpsAgent morning briefing*\n");
    let mut hidden = 0;
    for (name, items, total) in sections.iter().filter(|s| s.2 > 0) {
        out += &format!("*{name}* ({total})\n");
        for i in items {
            let alerted = i
                .alerted
                .as_ref()
                .map_or(String::new(), |t| format!(" (alerted {t})"));
            out += &format!(
                "• {}: {}{alerted}\n",
                capitalised(severity_label(i.severity)),
                slack_item(&i.title)
            );
        }
        hidden += total - items.len();
    }
    if let Some(h) = health {
        out += &format!("*Connection health:* {h}\n");
    }
    out += &format!("Open now: {}\n", severity_counts(&counts.open));
    out += &top_lines(top);
    if hidden > 0 {
        out += &format!("{hidden} more on the dashboard. ");
    }
    out + &format!("<{link}|Open the dashboard>")
}

fn health_line(h: &Health) -> String {
    let mut parts = vec![status_label(h.status)];
    if let Some(r) = h.reason.as_deref().and_then(reason_words) {
        parts.push(r.to_owned());
    }
    if h.partial {
        parts.push("last scan partial".into());
    }
    if h.stale {
        parts.push("no scan in 48 hours".into());
    }
    parts.join("; ")
}

/// A connection's `status_reason` code in plain words (the web's wording, shortened). Codes
/// with nothing to add, and codes we do not know, give `None`: a raw code is never shown.
pub(crate) fn reason_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "account_already_connected" => {
            "this AWS account is already connected to another OpsAgent organisation"
        }
        "external_id_not_enforced" => {
            "the role does not require OpsAgent's ExternalId, so it is not safe to use"
        }
        "account_mismatch" => "the role belongs to a different AWS account",
        "access_denied" => "AWS refused access to the role",
        "revoked_at_period_end" => "removed at the end of your billing period",
        c if c.starts_with("verify_error:") => "the last check could not finish",
        // customer_disconnected, organisation_deleted and anything unknown.
        _ => return None,
    })
}

pub(crate) fn capitalised(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

fn status_label(s: ConnectionStatus) -> String {
    format!("{s:?}").to_lowercase()
}

/// Escapes Slack's control characters (`&`, `<`, `>`) and breaks URL schemes, then caps at
/// ITEM_MAX with an ellipsis.
pub(crate) fn slack_item(s: &str) -> String {
    let e = s
        // Customer text never becomes a link: no client links a broken scheme.
        .replace("://", "[://]")
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    if e.chars().count() <= ITEM_MAX {
        return e;
    }
    let mut cut: String = e.chars().take(ITEM_MAX - 1).collect();
    // Never leave half an entity behind.
    if let Some(i) = cut.rfind('&').filter(|&i| !cut[i..].contains(';')) {
        cut.truncate(i);
    }
    cut + "…"
}

/// Last resort when even an item-free message is too long (an absurd link): cut on a char boundary.
fn hard_cap(mut s: String) -> String {
    if s.len() > SLACK_MAX {
        let mut i = SLACK_MAX;
        while !s.is_char_boundary(i) {
            i -= 1;
        }
        s.truncate(i);
    }
    debug_assert!(s.len() <= SLACK_MAX);
    s
}

pub(crate) fn severity_counts(c: &SeverityCounts) -> String {
    format!(
        "{} critical, {} high, {} medium, {} low, {} info",
        c.critical, c.high, c.medium, c.low, c.info
    )
}

pub(crate) fn usd(x: &f64) -> String {
    format!("${x:.2}")
}

pub(crate) fn signed_usd(x: &f64) -> String {
    let sign = if *x < 0.0 { '-' } else { '+' };
    format!("{sign}${:.2}", x.abs())
}

pub(crate) fn signed(x: &f64) -> String {
    format!("{x:+}")
}

impl RenderText for Weekly {
    fn render_text(&self) -> String {
        let plain = |s: &str| s.to_string();
        let mut out: String = weekly_lines(self, &plain, &plain)
            .iter()
            .map(|l| l.text.as_str())
            .collect();
        out += &weekly_tail(self, self.link.as_ref().map(|l| format!("Dashboard: {l}")));
        if let Some(url) = &self.unsubscribe_url {
            out += &format!("\nUnsubscribe: {url}\n");
        }
        out
    }
}

/// The weekly as Slack mrkdwn: escaped, bold labels, and fitted under SLACK_MAX. Slack drops
/// what the reader can find on the dashboard before what needs them: certificate items first,
/// then the per-check rows, then the optional detail, and the items awaiting a decision last.
/// The dashboard and human-review lines always stay.
pub fn render_slack(w: &Weekly) -> String {
    let bold = |s: &str| format!("*{s}*");
    let mut lines = weekly_lines(w, &slack_item, &bold);
    let tail = weekly_tail(
        w,
        w.link.as_ref().map(|l| format!("<{l}|Open the dashboard>")),
    );
    let note = "(truncated; full report on the dashboard)\n";
    let total = |lines: &[Line]| lines.iter().map(|l| l.text.len()).sum::<usize>();
    if total(&lines) + tail.len() <= SLACK_MAX {
        return lines.iter().map(|l| l.text.as_str()).collect::<String>() + &tail;
    }
    let mut dropped = false;
    while total(&lines) + note.len() + tail.len() > SLACK_MAX {
        // The lowest rank goes first, and the last line of that rank before the earlier ones.
        let next = lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| l.drop.map(|rank| (rank, std::cmp::Reverse(i))))
            .min();
        match next {
            Some((_, std::cmp::Reverse(i))) => {
                lines.remove(i);
                dropped = true;
            }
            None => break,
        }
    }
    let body: String = lines.iter().map(|l| l.text.as_str()).collect();
    hard_cap(body + if dropped { note } else { "" } + &tail)
}

fn weekly_tail(w: &Weekly, dashboard: Option<String>) -> String {
    let review = w.human_review_url.as_ref().map_or(String::new(), |u| {
        format!("Want an expert to look at this? Request a human review in your dashboard: {u}\n")
    });
    let dashboard = dashboard.map_or(String::new(), |d| format!("{d}\n"));
    format!("\n{dashboard}{review}")
}

type Fmt<'a> = &'a dyn Fn(&str) -> String;

/// One weekly line, and how soon Slack may drop it: `None` never, `Some(rank)` in ascending
/// order of rank, so the reader keeps what needs them longest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    text: String,
    drop: Option<u8>,
}

impl Line {
    fn keep(text: String) -> Self {
        Self { text, drop: None }
    }

    fn droppable(text: String, rank: u8) -> Self {
        Self {
            text,
            drop: Some(rank),
        }
    }
}

/// Certificate items go first: they are on the dashboard and a renewal date is rarely the
/// week's news.
const DROP_CERTIFICATES: u8 = 1;
/// Then detail: the untagged percentage, a spike day's baseline, the write candidates.
const DROP_OPTIONAL: u8 = 2;
/// Then one row per check; the open total and the awaiting list still say what is wrong.
const DROP_CHECKS: u8 = 3;
/// Last: the items awaiting a decision, which are the reason the mail was opened.
const DROP_AWAITING: u8 = 4;

/// One entry per line (each ends with `\n`); `esc` wraps user-derived text, `label` section names.
fn weekly_lines(w: &Weekly, esc: Fmt, label: Fmt) -> Vec<Line> {
    let mut out = vec![Line::keep(format!(
        "{} {} ({})\n\n",
        label("OpsAgent weekly report:"),
        esc(&w.connection_name),
        period_label(w.week_from, w.week_to)
    ))];
    if w.first_week {
        out.push(Line::keep(
            "This is the first week; baselines forming.\n".into(),
        ));
        out.push(Line::keep(format!(
            "{} {}\n",
            label("Inventory:"),
            severity_counts(&w.inventory)
        )));
        return out;
    }
    spend_lines(&mut out, w.spend.as_ref(), label);
    out.push(Line::keep(match &w.recommended_cost_action {
        Some(a) => format!(
            "{} {} (saves {}/month)\n",
            label("Recommended cost action:"),
            esc(&a.title),
            usd(&a.savings_monthly_usd)
        ),
        None => format!("{} none this week\n", label("Recommended cost action:")),
    }));
    let posture = match (w.posture.score, w.posture.delta) {
        (Some(score), Some(d)) => Some(format!("{score} ({})", signed(&d))),
        (score, _) => score.map(|s| s.to_string()),
    };
    if let Some(p) = posture {
        out.push(Line::keep(format!("{} {p}\n", label("Posture score:"))));
    }
    out.push(Line::keep(format!(
        "{} {}\n",
        label("Open now:"),
        severity_counts(&w.inventory)
    )));
    for c in &w.checks {
        out.push(Line::droppable(
            format!(
                "{} {} open ({} new, {} resolved this week)\n",
                label(&format!("{}:", c.name)),
                c.open,
                c.opened,
                c.resolved
            ),
            DROP_CHECKS,
        ));
    }
    out.push(Line::keep(format!(
        "{} {}\n",
        label("Backup coverage:"),
        backups_words(&w.backups)
    )));
    list(
        &mut out,
        label("Certificate expiry:"),
        &w.certificates,
        esc,
        DROP_CERTIFICATES,
    );
    out.push(Line::droppable(
        match w.untagged_spend_pct {
            Some(p) => format!("{} {p:.1}%\n", label("Untagged spend:")),
            // Not collected yet: say so, never a zero.
            None => format!("{} not tracked yet\n", label("Untagged spend:")),
        },
        DROP_OPTIONAL,
    ));
    list(
        &mut out,
        label("Awaiting your decision:"),
        &w.awaiting_decision,
        esc,
        DROP_AWAITING,
    );
    // The list is capped; the count is not, and a capped list that says nothing reads as all of
    // them.
    let open_critical_high = (w.inventory.critical + w.inventory.high) as usize;
    if open_critical_high > w.awaiting_decision.len() {
        let more = open_critical_high - w.awaiting_decision.len();
        out.push(Line::droppable(
            match &w.link {
                Some(_) => format!("  and {more} more open on the dashboard\n"),
                None => format!("  and {more} more open\n"),
            },
            DROP_AWAITING,
        ));
    }
    if !w.would_have_done.is_empty() {
        out.push(Line::droppable(
            format!("{}\n", label("What the agent would have done:")),
            DROP_OPTIONAL,
        ));
        out.extend(
            w.would_have_done
                .iter()
                .map(|l| Line::droppable(format!("  - {}\n", esc(l)), DROP_OPTIONAL)),
        );
    }
    out
}

/// "1 open issue", with the last restore test when one is recorded. No test is said out loud:
/// the mail never asks AWS about restore testing, so silence would read as a tested backup.
pub(crate) fn backups_words(b: &BackupStatus) -> String {
    let n = b.open_issues;
    let issues = format!("{n} open issue{}", if n == 1 { "" } else { "s" });
    match b.last_restore_test_on {
        Some(d) => format!("{issues}; last successful restore test {d}"),
        None => format!("{issues}; no restore test on record"),
    }
}

fn spend_lines(out: &mut Vec<Line>, spend: Option<&SpendSection>, label: Fmt) {
    let Some(s) = spend else {
        // Not collected yet: say so, never $0.00.
        out.push(Line::keep(format!("{} not tracked yet\n", label("Spend:"))));
        return;
    };
    out.push(Line::keep(format!(
        "{} {} this week vs {} last week ({})\n",
        label("Spend:"),
        usd(&s.this_week_usd),
        usd(&s.last_week_usd),
        signed_usd(&s.delta_usd)
    )));
    for (day, amount, baseline) in &s.anomalies {
        out.push(Line::droppable(
            format!(
                "  Anomaly {day}: {} vs baseline {}\n",
                usd(amount),
                usd(baseline)
            ),
            DROP_OPTIONAL,
        ));
    }
}

/// A named list; its items are droppable at `rank`, its name and the "none" line are not.
fn list(out: &mut Vec<Line>, name: String, items: &[Item], esc: Fmt, rank: u8) {
    out.push(Line::keep(format!("{name}\n")));
    if items.is_empty() {
        out.push(Line::keep("  none\n".into()));
    }
    for i in items {
        out.push(Line::droppable(
            format!("  - [{}] {}\n", severity_label(i.severity), esc(&i.title)),
            rank,
        ));
    }
}
