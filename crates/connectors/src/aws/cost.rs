use super::client::provider_err;
use crate::{ConnectorError, CostRow, Result};
use aws_sdk_costexplorer::types::{
    DateInterval, Granularity, GroupDefinition, GroupDefinitionType,
};
use chrono::{Days, NaiveDate};
use std::collections::BTreeMap;

pub const COST_ACTIONS: &[&str] = &["ce:GetCostAndUsage"];

// shortcut: ~70 lines, one paginated Cost Explorer call; split if a second cost query lands.
/// The row that carries every AWS credit and refund, one per day, so a service's row is its
/// gross charge and the credits are not netted into it.
pub const CREDITS_SERVICE: &str = "AWS credits and refunds";

/// One `GetCostAndUsage` request (pages followed): DAILY, grouped by RECORD_TYPE and SERVICE,
/// UnblendedCost, for the `days` days ending yesterday (`End` is exclusive). Credit and Refund
/// record types are summed into [`CREDITS_SERVICE`]; every other record type adds to its service.
pub async fn cost_daily(
    ce: &aws_sdk_costexplorer::Client,
    days: u32,
    today: NaiveDate,
) -> Result<Vec<CostRow>> {
    let start = today - Days::new(days.into());
    let period = DateInterval::builder()
        .start(start.to_string())
        .end(today.to_string())
        .build()
        .map_err(|e| ConnectorError::Provider(e.to_string()))?;
    let mut sums: BTreeMap<(NaiveDate, String), f64> = BTreeMap::new();
    let mut token = None;
    loop {
        let out = ce
            .get_cost_and_usage()
            .time_period(period.clone())
            .granularity(Granularity::Daily)
            .metrics("UnblendedCost")
            .group_by(
                GroupDefinition::builder()
                    .r#type(GroupDefinitionType::Dimension)
                    .key("RECORD_TYPE")
                    .build(),
            )
            .group_by(
                GroupDefinition::builder()
                    .r#type(GroupDefinitionType::Dimension)
                    .key("SERVICE")
                    .build(),
            )
            .set_next_page_token(token)
            .send()
            .await
            .map_err(provider_err)?;
        for r in out.results_by_time() {
            let day = r.time_period().map(|p| p.start()).unwrap_or_default();
            let date = NaiveDate::parse_from_str(day, "%Y-%m-%d")
                .map_err(|e| ConnectorError::Provider(format!("cost date {day}: {e}")))?;
            for g in r.groups() {
                let amount = g
                    .metrics()
                    .and_then(|m| m.get("UnblendedCost"))
                    .and_then(|m| m.amount())
                    .unwrap_or("0");
                let amount: f64 = amount
                    .parse()
                    .map_err(|e| ConnectorError::Provider(format!("cost amount {amount}: {e}")))?;
                let mut keys = g.keys().iter();
                let record_type = keys.next().map(String::as_str).unwrap_or_default();
                let service = match record_type {
                    "Credit" | "Refund" => CREDITS_SERVICE.to_owned(),
                    _ => keys.next().cloned().unwrap_or_default(),
                };
                *sums.entry((date, service)).or_default() += amount;
            }
        }
        token = out.next_page_token;
        if token.is_none() {
            return Ok(sums
                .into_iter()
                .map(|((date, service), amount_usd)| CostRow {
                    date,
                    service,
                    amount_usd,
                })
                .collect());
        }
    }
}
