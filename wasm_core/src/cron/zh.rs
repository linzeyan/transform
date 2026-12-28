//! A schedule in the words of Traditional Chinese (Taiwan). A Chinese sentence goes from
//! the month down to the second, the other way round from English, and says a range before
//! what happens in it, so it is built here rather than translated from the English one.

use super::{Item, Kind, Parsed, clock};

pub(super) const REBOOT: &str = "cron 啟動時執行一次。";

const WEEKDAYS: [&str; 7] = ["週日", "週一", "週二", "週三", "週四", "週五", "週六"];

pub(super) fn allowed(kind: Kind) -> &'static str {
    match kind {
        Kind::Month => "1–12 或 JAN–DEC",
        Kind::Weekday => "0–6 或 SUN–SAT",
        _ => kind.allowed(),
    }
}

/// The field on its own.
pub(super) fn field_words(kind: Kind, parsed: &Parsed) -> String {
    spaced(&match kind {
        _ if parsed.any() => each(kind, 1),
        Kind::Day => format!("每月{}", list(&phrases(kind, parsed))),
        Kind::Weekday => weekday_words(parsed, true),
        _ => list(&phrases(kind, parsed)),
    })
}

pub(super) fn sentence(fields: &[&Parsed], and: bool) -> String {
    let (second, rest) = match fields.len() {
        6 => (Some(fields[0]), &fields[1..]),
        _ => (None, fields),
    };
    let [minute, hour, day, month, weekday] = rest else {
        unreachable!("five fields after the seconds");
    };
    let time = time_words(second, minute, hour);
    let days = day_words(day, month, weekday, and);
    let date = match month_words(month) {
        Some(months) if days.is_empty() && time.of_day => format!("{months}每天"),
        // "8 月 1 日", but "1 月和 7 月的 1 日"; and "8 月的 1 日以及每週三", where the
        // month holds for both.
        Some(months)
            if days.is_empty()
                || days.starts_with('每')
                || (month.single().is_some() && !days.contains("以及")) =>
        {
            format!("{months}{days}")
        }
        Some(months) => format!("{months}的{days}"),
        None if days.is_empty() && time.of_day => "每天".into(),
        None => days,
    };
    let comma = !(time.clock
        || date.is_empty()
        || date.ends_with("每天")
        || (month.single().is_some() && day.any() && weekday.any()));
    spaced(&format!(
        "{date}{}{}。",
        if comma { "，" } else { "" },
        time.words
    ))
}

struct Time {
    words: String,
    /// Times of the day, `04:05`, rather than a rhythm.
    clock: bool,
    /// It starts at an hour, so something has to say which days.
    of_day: bool,
}

fn time_words(second: Option<&Parsed>, minute: &Parsed, hour: &Parsed) -> Time {
    let second = second.filter(|s| s.single() != Some(0));
    let second_value = match second {
        None => Some(None),
        Some(s) => s.single().map(Some),
    };
    if let (Some(m), Some(hours), Some(s)) = (minute.single(), hour.singles(), second_value) {
        let times: Vec<String> = hours.iter().map(|&h| clock(h, m, s)).collect();
        return Time {
            words: list(&times),
            clock: true,
            of_day: true,
        };
    }
    let mut chain = vec![(Kind::Hour, hour), (Kind::Minute, minute)];
    chain.extend(second.map(|s| (Kind::Second, s)));
    let (last, _) = *chain.last().expect("an hour and a minute");
    let mut words = String::new();
    let mut outer: Option<(Kind, &Parsed)> = None;
    // The level above when it is `*`: only a fixed value below it needs it said.
    let mut above = None;
    for (kind, field) in chain {
        if field.any() && kind != last {
            above = Some(kind);
            continue;
        }
        let fixed = field.singles().is_some();
        if let Some((outer_kind, outer_field)) = outer {
            if fixed && above.is_none() {
                words.push('的');
            } else {
                if steps(outer_field) {
                    words.push_str(match outer_kind {
                        Kind::Hour => "的那一小時",
                        _ => "的那一分鐘",
                    });
                }
                words.push('內');
            }
        }
        if let Some(above) = above.take().filter(|_| fixed) {
            words.push_str(&each(above, 1));
            words.push('的');
        }
        words.push_str(&list(&phrases(kind, field)));
        outer = Some((kind, field));
    }
    Time {
        words,
        clock: false,
        of_day: !hour.any() && !matches!(hour.items.as_slice(), [Item::All { .. }]),
    }
}

fn steps(field: &Parsed) -> bool {
    field
        .items
        .iter()
        .any(|item| matches!(item, Item::All { step } | Item::Range { step, .. } if *step > 1))
}

/// `None` for every month, which goes without saying.
fn month_words(month: &Parsed) -> Option<String> {
    (!month.any()).then(|| list(&phrases(Kind::Month, month)))
}

/// Empty when neither field restricts the day.
fn day_words(day: &Parsed, month: &Parsed, weekday: &Parsed, and: bool) -> String {
    let every_month = if month.any() { "每月" } else { "" };
    let days = || format!("{every_month}{}", list(&phrases(Kind::Day, day)));
    match (day.any(), weekday.any()) {
        (true, true) => String::new(),
        (false, true) => days(),
        (true, false) => weekday_words(weekday, month.any()),
        (false, false) if and => {
            format!("{}且為{}", days(), list(&phrases(Kind::Weekday, weekday)))
        }
        (false, false) => format!("{}以及{}", days(), weekday_words(weekday, month.any())),
    }
}

/// `1,5L`: the first is a day of every week, the second one of every month.
fn weekday_words(weekday: &Parsed, every_month: bool) -> String {
    let (monthly, weekly): (Vec<Item>, Vec<Item>) = weekday
        .items
        .iter()
        .cloned()
        .partition(|item| matches!(item, Item::LastWeekday(_) | Item::Nth { .. }));
    let words = |items: Vec<Item>| list(&phrases(Kind::Weekday, &Parsed { items, and: false }));
    let mut parts = Vec::new();
    if !weekly.is_empty() {
        let words = words(weekly);
        // "每週一到週五", but "每週從週日起每 2 天".
        let prefix = if words.starts_with('週') {
            "每"
        } else {
            "每週"
        };
        parts.push(format!("{prefix}{words}"));
    }
    if !monthly.is_empty() {
        let prefix = if every_month { "每月" } else { "" };
        parts.push(format!("{prefix}{}", words(monthly)));
    }
    parts.join("以及")
}

/// The field's items, its single values gathered where the first one stands.
fn phrases(kind: Kind, field: &Parsed) -> Vec<String> {
    let mut parts = Vec::new();
    let mut singles = Vec::new();
    let mut singles_at = None;
    for item in &field.items {
        match item {
            Item::Range { from, to, .. } if from == to => {
                singles_at.get_or_insert(parts.len());
                singles.push(*from);
            }
            _ => parts.push(item_words(kind, item)),
        }
    }
    if let Some(at) = singles_at {
        let numbers = || list(&singles.iter().map(u32::to_string).collect::<Vec<_>>());
        match kind {
            Kind::Second => parts.insert(at, format!("第{}秒", numbers())),
            Kind::Minute => parts.insert(at, format!("第{}分", numbers())),
            Kind::Hour => parts.insert(at, format!("{}時", numbers())),
            _ => {
                let values: Vec<String> = singles.iter().map(|&v| value(kind, v)).collect();
                parts.splice(at..at, values);
            }
        }
    }
    parts
}

fn item_words(kind: Kind, item: &Item) -> String {
    match item {
        Item::All { step } if *step > 1 && kind == Kind::Day => {
            format!("從1日起{}", each(kind, *step))
        }
        Item::All { step } if *step > 1 && kind == Kind::Weekday => {
            format!("從週日起{}", each(kind, *step))
        }
        Item::All { step } => each(kind, *step),
        Item::Range { from, to, step } => {
            let range = match kind {
                Kind::Second | Kind::Minute => format!("第{from}到{}", value(kind, *to)),
                _ => format!("{}到{}", value(kind, *from), value(kind, *to)),
            };
            match kind {
                Kind::Day | Kind::Month | Kind::Weekday if *step == 1 => range,
                _ => format!("{range}{}", each(kind, *step)),
            }
        }
        Item::LastDay => "最後一天".into(),
        Item::NearestWeekday(day) => format!("最接近{day}日的工作日"),
        Item::LastWeekday(day) => format!("最後一個{}", value(kind, *day)),
        Item::Nth { weekday, nth } => format!("第{nth}個{}", value(kind, *weekday)),
    }
}

fn value(kind: Kind, value: u32) -> String {
    match kind {
        Kind::Second => format!("{value}秒"),
        Kind::Minute => format!("{value}分"),
        Kind::Hour => format!("{value}時"),
        Kind::Day => format!("{value}日"),
        Kind::Month => format!("{value}月"),
        Kind::Weekday => WEEKDAYS[value as usize % 7].into(),
    }
}

fn each(kind: Kind, step: u32) -> String {
    let (one, many) = match kind {
        Kind::Second => ("秒", "秒"),
        Kind::Minute => ("分鐘", "分鐘"),
        Kind::Hour => ("小時", "小時"),
        Kind::Day | Kind::Weekday => ("天", "天"),
        Kind::Month => ("月", "個月"),
    };
    match step {
        1 => format!("每{one}"),
        _ => format!("每{step}{many}"),
    }
}

/// 甲, 甲和乙, 甲、乙和丙.
fn list(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{}和{last}", rest.join("、")),
    }
}

/// A space between a Han character and a letter or digit, as the page writes them.
fn spaced(text: &str) -> String {
    let han = |c: char| ('\u{4e00}'..='\u{9fff}').contains(&c);
    let mut out = String::with_capacity(text.len() + 16);
    let mut before = None;
    for c in text.chars() {
        if before.is_some_and(|b: char| {
            (han(b) && c.is_ascii_alphanumeric()) || (b.is_ascii_alphanumeric() && han(c))
        }) {
            out.push(' ');
        }
        out.push(c);
        before = Some(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::read_cron_in;

    #[test]
    fn says_what_a_schedule_means() {
        for (expression, expected) in [
            ("* * * * *", "每分鐘。"),
            ("5 4 * * *", "每天 04:05。"),
            ("5 0 * 8 *", "8 月每天 00:05。"),
            ("15 14 1 * *", "每月 1 日 14:15。"),
            ("0 22 * * 1-5", "每週一到週五 22:00。"),
            ("23 0-20/2 * * *", "每天 0 時到 20 時每 2 小時的第 23 分。"),
            ("5 4 * * sun", "每週日 04:05。"),
            ("0 0,12 1 */2 *", "每 2 個月的 1 日 00:00 和 12:00。"),
            ("0 4 8-14 * *", "每月 8 日到 14 日 04:00。"),
            ("0 0 1,15 * 3", "每月 1 日和 15 日以及每週三 00:00。"),
            ("0 0 1 8 3", "8 月的 1 日以及每週三 00:00。"),
            ("*/15 * * * *", "每 15 分鐘。"),
            ("*/5 * * 8 *", "8 月每 5 分鐘。"),
            ("*/5 * * */2 *", "每 2 個月，每 5 分鐘。"),
            (
                "*/15 9-17 * * 1-5",
                "每週一到週五，9 時到 17 時每小時內每 15 分鐘。",
            ),
            ("0 * * * *", "每小時的第 0 分。"),
            ("0 */6 * * *", "每 6 小時的第 0 分。"),
            ("*/20 */6 * * *", "每 6 小時的那一小時內每 20 分鐘。"),
            ("* 9 * * *", "每天 9 時內每分鐘。"),
            ("0,30 * * jan-mar *", "1 月到 3 月，每小時的第 0 和 30 分。"),
            ("5,7,10-12 * * * *", "第 5 和 7 分和第 10 到 12 分每分鐘。"),
            ("0 9 * * 1,3,5", "每週一、週三和週五 09:00。"),
            ("0 0 L * *", "每月最後一天 00:00。"),
            ("0 0 L 2 *", "2 月最後一天 00:00。"),
            ("0 0 * * 5L", "每月最後一個週五 00:00。"),
            ("0 0 * * 1#2", "每月第 2 個週一 00:00。"),
            ("0 0 * * 1,5L", "每週一以及每月最後一個週五 00:00。"),
            ("0 12 15W * *", "每月最接近 15 日的工作日 12:00。"),
            ("0 0 */2 * 1", "每月從 1 日起每 2 天且為週一 00:00。"),
            ("0 0 1 * +MON", "每月 1 日且為週一 00:00。"),
            ("0 0 1 1 *", "1 月 1 日 00:00。"),
            ("0 0 1 1,7 *", "1 月和 7 月的 1 日 00:00。"),
            ("0 0 * * */2", "每週從週日起每 2 天 00:00。"),
            ("30 0 0 * * *", "每天 00:00:30。"),
            ("0 30 9 * * *", "每天 09:30。"),
            ("*/10 * * * * *", "每 10 秒。"),
            ("30 * * * * *", "每分鐘的第 30 秒。"),
            ("30 * 9 * * *", "每天 9 時內每分鐘的第 30 秒。"),
            ("30 */5 * * * *", "每 5 分鐘的第 30 秒。"),
            ("*/10 */5 * * * *", "每 5 分鐘的那一分鐘內每 10 秒。"),
            ("@reboot", "cron 啟動時執行一次。"),
        ] {
            let reading = read_cron_in(expression, true).expect("reads");
            assert_eq!(reading.words, expected, "{expression}");
        }
    }

    #[test]
    fn says_what_each_field_means() {
        for (expression, expected) in [
            ("* * * * *", ["每分鐘", "每小時", "每天", "每月", "每天"]),
            (
                "0,15,30 9 1,15 1,7 1,3",
                [
                    "第 0、15 和 30 分",
                    "9 時",
                    "每月 1 日和 15 日",
                    "1 月和 7 月",
                    "每週一和週三",
                ],
            ),
            (
                "5-40/5 9-17 L */3 1#2",
                [
                    "第 5 到 40 分每 5 分鐘",
                    "9 時到 17 時每小時",
                    "每月最後一天",
                    "每 3 個月",
                    "每月第 2 個週一",
                ],
            ),
        ] {
            let reading = read_cron_in(expression, true).expect("reads");
            let words: Vec<&str> = reading.fields.iter().map(|f| f.words.as_str()).collect();
            assert_eq!(words, expected, "{expression}");
        }
        let reading = read_cron_in("0 0 1 1 1", true).expect("reads");
        assert_eq!(reading.fields[3].allowed, "1–12 或 JAN–DEC");
        assert_eq!(reading.fields[3].name, "Month", "the page has its names");
    }
}
