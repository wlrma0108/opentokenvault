//! Evidence report: what left, what was masked and what was refused in a
//! period, drawn from a verified audit log.
//!
//! The report is Markdown in Korean, for the people who ask for it: internal
//! audit and the regulator. It holds counts and masked paths only, like the
//! log itself, and says what it does not prove.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use otv_core::audit::{self, AuditEntry, AuditError, AuditVerifier, Checks, VerifyReport};
use otv_core::PiiKind;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime, UtcOffset};

/// Refused requests listed one by one; the rest are only counted.
const MAX_LISTED: usize = 50;

/// What to report on.
#[derive(Debug, Default)]
pub struct Options {
    /// First and last day (Korean time), both included. `None` is open.
    pub from: Option<Date>,
    /// See `from`.
    pub to: Option<Date>,
    /// Head hash recorded outside earlier.
    pub anchor: Option<String>,
    /// Key that must have signed every entry.
    pub key: Option<AuditVerifier>,
    /// Accept that the first files of the log are missing.
    pub partial: bool,
}

#[derive(Default)]
struct Sums {
    sent: u64,
    masked: BTreeMap<String, u64>,
    uninspected: u64,
    answered: u64,
    refused_by_upstream: u64,
    unreachable: u64,
    cancelled: u64,
    cut: u64,
    blocked: BTreeMap<String, u64>,
}

impl Sums {
    fn masked_total(&self) -> u64 {
        self.masked.values().sum()
    }
    fn blocked_total(&self) -> u64 {
        self.blocked.values().sum()
    }
}

/// Verify the log at `path` and describe the chosen period.
pub fn render(path: &Path, o: &Options) -> Result<String, AuditError> {
    let kst = UtcOffset::from_hms(9, 0, 0).expect("valid offset");
    let mut all = Sums::default();
    let mut days: BTreeMap<Date, Sums> = BTreeMap::new();
    let mut callers: BTreeMap<String, Sums> = BTreeMap::new();
    let mut policies: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let mut listed: Vec<String> = Vec::new();
    let mut range: Option<(u64, u64)> = None;

    let checks = Checks {
        anchor: o.anchor.as_deref(),
        key: o.key.as_ref(),
        partial: o.partial,
    };
    let verified = audit::verify_each(path, checks, |e| {
        let Ok(at) = OffsetDateTime::parse(&e.ts, &Rfc3339).map(|t| t.to_offset(kst)) else {
            return;
        };
        let day = at.date();
        if o.from.is_some_and(|f| day < f) || o.to.is_some_and(|t| day > t) {
            return;
        }
        range = Some((range.map_or(e.seq, |r| r.0), e.seq));
        let caller = match e.detail["caller"]["name"].as_str() {
            Some("") => "(이름 없는 인증서)".to_owned(),
            Some(name) => name.to_owned(),
            None => "(확인 안 됨)".to_owned(),
        };
        for sums in [
            &mut all,
            days.entry(day).or_default(),
            callers.entry(caller.clone()).or_default(),
        ] {
            add(sums, e);
        }
        if e.event == "egress" {
            let used = policies
                .entry(policy_text(&e.detail["policy"]))
                .or_insert_with(|| (day.to_string(), 0));
            used.1 += 1;
        }
        if e.event == "egress_blocked" && listed.len() < MAX_LISTED {
            let clock = at.time();
            listed.push(format!(
                "| {} | {day} {:02}:{:02}:{:02} | {} | {} {} | {} |",
                e.seq,
                clock.hour(),
                clock.minute(),
                clock.second(),
                cell(&caller),
                cell(e.detail["method"].as_str().unwrap_or("")),
                cell(e.detail["path"].as_str().unwrap_or("")),
                reason_ko(e.detail["reason"].as_str().unwrap_or("")),
            ));
        }
    })?;
    Ok(write(
        path, o, &verified, range, &all, &days, &callers, &policies, &listed,
    ))
}

fn add(sums: &mut Sums, e: &AuditEntry) {
    match e.event.as_str() {
        "egress" => {
            sums.sent += 1;
            sums.uninspected += e.detail["encoded"]["uninspected"].as_u64().unwrap_or(0);
            for part in ["body", "url", "headers"] {
                for (kind, n) in e.detail["masked"][part].as_object().into_iter().flatten() {
                    *sums.masked.entry(kind.clone()).or_default() += n.as_u64().unwrap_or(0);
                }
            }
        }
        "egress_result" => match e.detail["status"].as_u64() {
            Some(200..=399) => sums.answered += 1,
            Some(_) => sums.refused_by_upstream += 1,
            None if e.detail["error"] == "cancelled" => sums.cancelled += 1,
            None => sums.unreachable += 1,
        },
        "egress_blocked" => {
            let reason = e.detail["reason"].as_str().unwrap_or("");
            *sums.blocked.entry(reason.to_owned()).or_default() += 1;
        }
        "egress_blocked_more" => {
            let reason = e.detail["reason"].as_str().unwrap_or("");
            let count = e.detail["count"].as_u64().unwrap_or(0);
            *sums.blocked.entry(reason.to_owned()).or_default() += count;
        }
        "egress_answer_cut" => sums.cut += 1,
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn write(
    path: &Path,
    o: &Options,
    verified: &VerifyReport,
    range: Option<(u64, u64)>,
    all: &Sums,
    days: &BTreeMap<Date, Sums>,
    callers: &BTreeMap<String, Sums>,
    policies: &BTreeMap<String, (String, u64)>,
    listed: &[String],
) -> String {
    let mut s = String::new();
    let day = |d: Option<Date>, open: &str| d.map_or(open.to_owned(), |d| d.to_string());
    let _ = writeln!(s, "# 외부 반출 통제 증거 리포트\n");
    let _ = writeln!(
        s,
        "- 기간(한국 시각): {} ~ {}",
        day(o.from, "기록 시작"),
        day(o.to, "기록 끝")
    );
    let file = path.file_name().unwrap_or_default().to_string_lossy();
    let files = match verified.files {
        1 => String::new(),
        n => format!(", 파일 {n}개"),
    };
    let _ = writeln!(
        s,
        "- 감사로그: `{file}`, 전체 {}건{files}",
        verified.entries
    );
    if let Some((first, last)) = range {
        let _ = writeln!(s, "- 이 기간의 항목 번호: {first} ~ {last}");
    }

    let _ = writeln!(s, "\n## 1. 기록의 무결성\n\n| 확인 | 결과 |\n|---|---|");
    let _ = match verified.first_seq {
        0 => writeln!(s, "| 해시체인 | 처음부터 끝까지 이어짐 |"),
        n => writeln!(
            s,
            "| 해시체인 | {n}번 항목부터 끝까지 이어짐. **그 앞의 파일은 없음** |"
        ),
    };
    let signature = match (&o.key, verified.signed) {
        (Some(k), _) => format!("모든 항목이 키 `{}`의 서명과 일치", k.key_id()),
        (None, true) => "**확인 안 함** (`--public-key`를 주면 확인)".into(),
        (None, false) => "**없음** (파일을 통째로 다시 만든 경우를 가려내지 못함)".into(),
    };
    let _ = writeln!(s, "| 전자서명 | {signature} |");
    let anchor = match &o.anchor {
        Some(a) => format!("`{}`이 기록 안에 있음", cell(a)),
        None => "**확인 안 함** (끝부분이 잘려 나갔는지 알 수 없음)".into(),
    };
    let _ = writeln!(s, "| 외부에 적어 둔 해시 | {anchor} |");
    let _ = writeln!(s, "| 마지막 해시 | `{}` |", verified.head_hash);

    let _ = writeln!(s, "\n## 2. 요약\n\n| | 건수 |\n|---|---:|");
    let _ = writeln!(s, "| 외부로 보낸 요청 | {} |", all.sent);
    let _ = writeln!(s, "| └ 상대가 받아 답함 | {} |", all.answered);
    let _ = writeln!(s, "| └ 상대가 오류로 답함 | {} |", all.refused_by_upstream);
    let _ = writeln!(s, "| └ 연결 실패·시간 초과 | {} |", all.unreachable);
    let _ = writeln!(
        s,
        "| └ 답이 오기 전에 호출한 쪽이 끊음 | {} |",
        all.cancelled
    );
    let known = all.answered + all.refused_by_upstream + all.unreachable + all.cancelled;
    let _ = writeln!(
        s,
        "| └ 결과 기록 없음 | {} |",
        all.sent.saturating_sub(known)
    );
    let _ = writeln!(s, "| 답하는 도중에 끊김 | {} |", all.cut);
    let _ = writeln!(s, "| 보내기 전에 지운 정보 | {} |", all.masked_total());
    let _ = writeln!(s, "| 막은 요청 | {} |", all.blocked_total());
    let _ = writeln!(s, "| 검사하지 못하고 보낸 값 | {} |", all.uninspected);

    let _ = writeln!(s, "\n## 3. 지운 정보의 종류\n\n| 종류 | 건수 |\n|---|---:|");
    for (kind, n) in &all.masked {
        let _ = writeln!(s, "| {} | {n} |", kind_ko(kind));
    }
    let _ = writeln!(s, "\n## 4. 막은 이유\n\n| 이유 | 건수 |\n|---|---:|");
    for (reason, n) in &all.blocked {
        let _ = writeln!(s, "| {} | {n} |", reason_ko(reason));
    }

    let head = "보낸 요청 | 지운 정보 | 막은 요청 | 검사 못 한 값 |\n|---|---:|---:|---:|---:|";
    let line = |s: &mut String, name: &str, x: &Sums| {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} |",
            cell(name),
            x.sent,
            x.masked_total(),
            x.blocked_total(),
            x.uninspected
        );
    };
    let _ = writeln!(s, "\n## 5. 호출한 시스템별\n\n| 시스템 | {head}");
    for (name, x) in callers {
        line(&mut s, name, x);
    }
    let _ = writeln!(s, "\n## 6. 날짜별\n\n| 날짜 | {head}");
    for (d, x) in days {
        line(&mut s, &d.to_string(), x);
    }

    let _ = writeln!(
        s,
        "\n## 7. 적용한 마스킹 정책\n\n| 정책 | 처음 쓰인 날 | 요청 |\n|---|---|---:|"
    );
    for (policy, (since, n)) in policies {
        let _ = writeln!(s, "| {} | {since} | {n} |", cell(policy));
    }

    if !listed.is_empty() {
        let _ = writeln!(
            s,
            "\n## 8. 막은 요청 목록\n\n| 번호 | 시각 | 시스템 | 요청 | 이유 |\n|---:|---|---|---|---|"
        );
        for l in listed {
            let _ = writeln!(s, "{l}");
        }
        let rest = all.blocked_total().saturating_sub(listed.len() as u64);
        if rest > 0 {
            let _ = writeln!(
                s,
                "\n이 밖에 {rest}건이 더 있습니다. 같은 이유로 짧은 시간에 되풀이된 요청은 기록에 건수만 남습니다."
            );
        }
    }

    s.push_str(
        "\n## 이 리포트가 증명하지 않는 것\n\n\
        - 프록시를 거치지 않고 나간 요청. 네트워크에서 다른 경로를 막았는지는 따로 확인해야 합니다.\n\
        - 탐지하지 못한 정보. 이름과 주소는 놓칠 수 있고, \"검사하지 못하고 보낸 값\"은 내용을 보지 않은 것입니다.\n\
        - 결과가 적히지 않은 요청이 도착했는지. 보내기 직전과 답이 온 뒤에 따로 기록하므로, 그 사이에 멈추면 앞의 기록만 남습니다.\n",
    );
    s
}

/// `{"default":"redact","overrides":{"card_number":"partial"}}` in one line.
fn policy_text(policy: &Value) -> String {
    let mut out = format!("기본 {}", policy["default"].as_str().unwrap_or("?"));
    for (kind, mode) in policy["overrides"].as_object().into_iter().flatten() {
        let _ = write!(out, ", {} {}", kind_ko(kind), mode.as_str().unwrap_or("?"));
    }
    out
}

/// Text for a Markdown table cell. Paths come from callers.
fn cell(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '|' => '¦',
            '<' => '‹',
            '>' => '›',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

fn kind_ko(kind: &str) -> String {
    let known = serde_json::from_value::<PiiKind>(kind.into());
    match known {
        Ok(PiiKind::Rrn) => "주민·외국인등록번호",
        Ok(PiiKind::Passport) => "여권번호",
        Ok(PiiKind::DriverLicense) => "운전면허번호",
        Ok(PiiKind::CardNumber) => "카드번호",
        Ok(PiiKind::Phone) => "전화번호",
        Ok(PiiKind::Email) => "이메일",
        Ok(PiiKind::BusinessNumber) => "사업자등록번호",
        Ok(PiiKind::AccountNumber) => "계좌번호",
        Ok(PiiKind::Address) => "주소",
        Ok(PiiKind::Name) => "이름",
        Ok(PiiKind::Secret) => "비밀정보(키·비밀번호)",
        Err(_) => return cell(kind),
    }
    .to_owned()
}

fn reason_ko(reason: &str) -> String {
    match reason {
        "uninspectable_attachment" => "검사할 수 없는 첨부",
        "uninspectable_header" => "검사할 수 없는 헤더",
        "body_too_large" => "본문 크기 초과",
        "non_text_body" => "텍스트가 아닌 본문",
        "unparsable_json" => "해석할 수 없는 JSON",
        "no_client_certificate" => "클라이언트 인증서 없음",
        "unsafe_path" => "상위 경로로 벗어나는 주소",
        "caller_limit" => "한 앱의 동시 요청 상한 초과",
        "too_many_requests" => "동시 요청 상한 초과",
        "body_incomplete" => "끝까지 오지 않은 본문",
        "internal_error" => "검사 중 내부 오류",
        "body_timeout" => "본문 수신 시간 초과",
        "unsupported_method" => "허용하지 않는 메서드",
        other => return cell(other),
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use otv_core::AuditLog;
    use serde_json::json;

    fn log() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        let policy = json!({"default": "redact", "overrides": {"card_number": "partial"}});
        for _ in 0..2 {
            log.append(
                "egress",
                "a",
                json!({"caller": {"name": "loan-review"}, "policy": policy,
                    "masked": {"body": {"rrn": 2}, "url": {"phone": 1}, "headers": {}},
                    "encoded": {"uninspected": 1}}),
            )
            .unwrap();
        }
        log.append("egress_result", "a", json!({"status": 200}))
            .unwrap();
        log.append("egress_result", "a", json!({"error": "timeout"}))
            .unwrap();
        log.append(
            "egress_blocked_more",
            "",
            json!({"caller": null, "reason": "body_timeout", "count": 7, "since": ""}),
        )
        .unwrap();
        log.append(
            "egress_answer_cut",
            "a",
            json!({"error": "failed", "bytes": 3}),
        )
        .unwrap();
        log.append(
            "egress_blocked",
            "b",
            json!({"caller": null, "method": "POST", "path": "/v1/a|b<img>", "reason": "body_too_large"}),
        )
        .unwrap();
        (dir, path)
    }

    #[test]
    fn counts_what_left_and_what_did_not() {
        let (_dir, path) = log();
        let r = render(&path, &Options::default()).unwrap();
        for line in [
            "| 외부로 보낸 요청 | 2 |",
            "| └ 상대가 받아 답함 | 1 |",
            "| └ 연결 실패·시간 초과 | 1 |",
            "| 보내기 전에 지운 정보 | 6 |",
            "| 막은 요청 | 8 |",
            "| 본문 수신 시간 초과 | 7 |",
            "| 답하는 도중에 끊김 | 1 |",
            "이 밖에 7건이 더",
            "| 검사하지 못하고 보낸 값 | 2 |",
            "| 주민·외국인등록번호 | 4 |",
            "| 전화번호 | 2 |",
            "| 본문 크기 초과 | 1 |",
            "| loan-review | 2 | 6 | 0 | 2 |",
            "| (확인 안 됨) | 0 | 0 | 8 | 0 |",
            "| POST /v1/a¦b‹img› |",
        ] {
            assert!(r.contains(line), "{line} not in\n{r}");
        }
        assert!(r.contains("| 기본 redact, 카드번호 partial | "), "{r}");
        assert!(r.contains("| 전자서명 | **없음**"), "{r}");
    }

    #[test]
    fn only_the_chosen_days_count() {
        let (_dir, path) = log();
        let today = OffsetDateTime::now_utc()
            .to_offset(UtcOffset::from_hms(9, 0, 0).unwrap())
            .date();
        let sent = |from, to| {
            let o = Options {
                from,
                to,
                ..Default::default()
            };
            render(&path, &o)
                .unwrap()
                .contains("| 외부로 보낸 요청 | 2 |")
        };
        assert!(sent(today.previous_day(), today.next_day()));
        assert!(!sent(today.next_day().unwrap().next_day(), None));
        assert!(!sent(None, today.previous_day().unwrap().previous_day()));
    }

    #[test]
    fn no_report_from_a_log_that_was_changed() {
        let (_dir, path) = log();
        let changed = std::fs::read_to_string(&path)
            .unwrap()
            .replacen("\"rrn\":2", "\"rrn\":0", 1);
        std::fs::write(&path, changed).unwrap();
        assert!(render(&path, &Options::default()).is_err());
    }
}
