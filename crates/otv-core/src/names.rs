//! Context-based Korean personal-name detection.
//!
//! A Korean name is a surname (one syllable, or a compound like 남궁) plus a
//! one- or two-syllable given name, i.e. two to four Hangul syllables with
//! no checksum. Almost any two- or three-syllable word could be a name, so
//! this detector only reports a candidate when the context says it is one:
//!
//! 1. **label before**: `성명: 홍길동`, `예금주 홍길동`, `고객명=김민지`
//! 2. **honorific / title after**: `홍길동 님`, `김민지 고객`, `박지성 감독`
//! 3. **age or job in parentheses** (news style): `홍길동(45)`, `홍길동(45·회사원)`
//! 4. **role before** (`고객 홍길동`, `차주 홍길동은`), unless the word is one
//!    that ordinary text uses (`고객 정보를`, `차주 한도는`)
//! 5. **surname + 씨 / 모씨**: `박씨`, `김모(33)씨` (only the surname is reported)
//!
//! Common words that begin with a surname syllable and are often followed by
//! a title (정부 대표, 한국 대표, 이번 사장 …) are excluded by a stop list.
//! The stop list and rules were tuned on the KLUE-NER *train* split only; the
//! reported numbers are on the held-out *dev* split (`bench/external`).
//!
//! This is a precision-first rule set, not a statistical NER model. It will
//! miss names in free text with no such context ("어제 철수랑 만났다").

use std::collections::{HashMap as StdHashMap, HashSet as StdHashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::LazyLock;

use regex::Regex;

use crate::names_data::{
    GIVEN_NAMES, KNOWN_WORDS, LEFT_WORDS, STOP_WORDS, SYL_BIAS, SYL_FIRST, SYL_SECOND, SYL_UNSEEN,
};

/// Compound surnames first, so the alternation prefers them.
const SURNAMES: &str = "남궁|황보|제갈|선우|독고|사공|서문|동방|\
김|이|박|최|정|강|조|윤|장|임|한|오|서|신|권|황|안|송|전|홍|유|고|문|양|손|배|백|허|남|심|노|하|곽|성|차|주|우|구|민|류|나|진|지|엄|채|원|천|방|공|현|함|변|염|여|추|도|소|석|선|설|마|길|연|위|표|명|기|반|라|왕|금|옥|육|인|맹|제|모|탁|국|어|은|편|용|예|경|봉|사|부|가|복|태|목|형|계|피|두|감|음|빈|동|온|호|범|좌|팽|승|간|상|시|갈|단|견|당|화|창|옹|구";

/// Labels that introduce a person's name in forms, records and prompts.
const LABELS: &str = "성명|이름|성함|고객명|고객 성명|회원명|가입자명|가입자|예금주명|예금주|수취인명|수취인|송금인|입금자명|입금자|받는 ?분|보내는 ?분|받는 ?사람|보내는 ?사람|담당자명|담당자|신청인|신청자|계약자|피보험자|보험수익자|명의자|대표자|수령인|주문자|환자명|성명\\(한글\\)|(?i:name)";

/// Roles in financial text that a bare name often follows. Unlike a label,
/// a role is also followed by ordinary nouns, so the word itself is checked.
const ROLES: &str = "고객|회원|차주|채무자|채권자|보증인|연대보증인|대출자|민원인|피해자|상속인|피상속인|직원|행원|상담원|보호자|투자자|대리인|신고인|의뢰인|임차인|임대인|본인|배우자|가맹점주|수익자|위임인";

/// Given names common among older customers, for use behind a role. KLUE is
/// news text and has few.
const OLDER_GIVEN: &str = "영자|정자|순자|옥자|춘자|경자|숙자|명자|미자|말자|복자|화자|혜자|금자|길자|영숙|정숙|순옥|영순|정순|복순|말순|금순|옥순|춘식|영식|영수|영철|영호|길동|순이|점례|분이";

/// Words of CRM and banking text that look like a name to the syllable model
/// and that the learned tables lack.
const CRM_WORDS: &[&str] = &[
    "배정",
    "사은품",
    "연소득",
    "유효성",
    "하소연",
    // read as names in the tuning half of the finance Q&A and dialogue sets
    "주유비",
    "이태원",
    "한옥마",
    "원이지",
    "형이지",
    "편이지",
    "형이라",
    "전이라",
    "신이라",
    "금이나",
    "반이나",
    "국이나",
    "공이나",
    "인스타",
    "라이트",
    "나이스",
    "모멘텀",
    "부띠끄",
    "유지율",
    "반영이",
    "배정은",
    "사양은",
    "인턴십",
    "임대인",
    "유채꽃",
    "주지만",
    "가지만",
    "오지만",
    "두지만",
    "온스만",
    "모바일",
    "고효율",
    "상담사",
    "상호명",
    "당해연",
    "제기하",
    "부탁드",
    "부팀장",
    "부담임",
    "한바퀴",
    "하느",
    "상무",
];

/// Log-odds a word needs behind a role: lower than [`SYL_THRESHOLD`], since
/// the role is evidence too; higher if ordinary text uses the word.
const ROLE_THRESHOLD: f32 = -2.0;
const ROLE_KNOWN_THRESHOLD: f32 = 1.0;

/// Honorifics that may follow a name directly or after one space.
const HONORIFICS: &str = "님|씨|고객님|회원님";

/// Titles that follow a name after exactly one space (`박원순 시장`).
const TITLES: &str = "고객|회원|선생님|교수|대표이사|대표|사장|회장|부회장|이사장|상무|전무|부장|차장|과장|대리|주임|팀장|실장|본부장|원장|소장|국장|센터장|지점장|점장|행장|의원|장관|차관|대통령|총리|위원장|시장|군수|구청장|도지사|감독|코치|기자|앵커|작가|변호사|판사|검사|여사|전 대통령|전 대표|당선인|후보|총재|총장";

/// Titles that are also everyday nouns after an ordinary word ("부동산 시장",
/// "신규 고객"), so they are weaker evidence than "의원" or "님".
const WEAK_TITLES: &str =
    "시장|고객|회원|대표|후보|작가|여사|기자|의원|원장|소장|국장|실장|팀장|점장|회장|이사장";

/// Surnames that are hardly ever a word of their own, so that "박 시장" is a
/// person and "금 시장" is not.
const PLAIN_SURNAMES: &str = "김|이|박|최|정|강|조|윤|장|임|한|오|서|신|권|황|안|송|홍|유|문|양|손|배|백|허|남|심|노|곽|성|차|우|민|류|엄|채|천|방|공|함|변|염|추|석|선|길|표|왕|옥|맹|제|탁|국|봉";

/// Surnames that do not modify a title as a prefix does (정교수, 부팀장, 신회장).
const CLEAR_SURNAMES: &str = "김이박최강윤장임오서권황안송홍문양손배백허심노곽류엄채천";

/// Titles that people write right after a surname.
const JOINED_TITLES: &str =
    "사장|회장|상무|전무|부장|차장|과장|대리|주임|팀장|실장|교수|원장|소장|국장|의원";

/// What turns a two-syllable noun or verb stem into a longer word:
/// "조정은", "감소율", "상승하(는)", "예금한".
const WORD_ENDINGS: &str = "이가은는을를의와과도만에로들적화형별율률비권성일한할하해된된될되돼던인란나라지건기상중장가고며면서국비선용자식";

/// Common words that begin with a surname syllable (prefix match). Written
/// by hand; [`STOP_WORDS`] adds exact strings learned from KLUE train.
const STOP: &[&str] = &[
    "정부",
    "한국",
    "이번",
    "이후",
    "이전",
    "이날",
    "이상",
    "이하",
    "이미",
    "이제",
    "이어",
    "이들",
    "이른바",
    "전국",
    "전체",
    "전날",
    "전년",
    "전문",
    "전직",
    "전임",
    "전략",
    "전자",
    "전기",
    "신임",
    "신규",
    "신한",
    "공동",
    "공식",
    "공사",
    "공단",
    "국민",
    "국내",
    "국회",
    "국제",
    "국가",
    "국무",
    "김치",
    "조사",
    "조합",
    "주요",
    "주식",
    "주무",
    "주한",
    "부부",
    "부산",
    "부사",
    "부대",
    "부처",
    "대표",
    "현지",
    "현대",
    "현직",
    "원내",
    "원래",
    "도내",
    "도시",
    "도청",
    "시내",
    "시장",
    "시민",
    "시청",
    "구청",
    "구단",
    "군청",
    "강남",
    "강서",
    "강원",
    "경기",
    "경남",
    "경북",
    "경찰",
    "고객",
    "고문",
    "고위",
    "기업",
    "기존",
    "기획",
    "기관",
    "기술",
    "노동",
    "노조",
    "당시",
    "당국",
    "당대표",
    "동시",
    "동안",
    "명예",
    "모두",
    "모든",
    "문화",
    "민간",
    "민주",
    "방송",
    "백화",
    "사업",
    "사내",
    "사무",
    "사장",
    "사회",
    "상임",
    "상장",
    "서울",
    "선임",
    "설립",
    "성남",
    "소속",
    "송파",
    "수석",
    "안전",
    "양국",
    "여당",
    "연구",
    "연합",
    "연임",
    "영업",
    "오는",
    "우리",
    "원장",
    "위원",
    "유명",
    "은행",
    "인천",
    "임원",
    "장관",
    "전남",
    "전북",
    "정책",
    "정치",
    "제일",
    "제주",
    "조직",
    "지난",
    "지역",
    "지방",
    "진행",
    "차기",
    "차관",
    "채권",
    "최고",
    "최근",
    "최초",
    "충남",
    "충북",
    "하나",
    "한편",
    "함께",
    "해당",
    "현재",
    "현역",
    "홍보",
    "황금",
    "회사",
    "금융",
    "공정",
    "주주",
    "감사",
    "남편",
    "아내",
    "선배",
    "후배",
    "동생",
    "형님",
    "부인",
    "부친",
    "모친",
    "단장",
    "단독",
    "반대",
    "방문",
    "계열",
    "총괄",
    "고교",
    "대학",
    "학교",
    "중앙",
    "지점",
    "지사",
    "지원",
    "지주",
    "편집",
    "용역",
    "온라인",
    "주인",
    "주민",
    "주장",
    "주재",
    "주최",
    "주관",
    "주도",
    "구성",
    "구조",
    "정상",
    "정식",
    "정규",
    "정무",
    "성공",
    "성장",
    "선거",
    "선출",
    "명단",
    "문재",
    "안내",
    "안팎",
    "유일",
    "유력",
    "임시",
    "임기",
    "장기",
    "장애",
    "제작",
    "제외",
    "조기",
    "차장",
    "추가",
    "추천",
    "태국",
    "표결",
    "하원",
    "상원",
    "한미",
    "한일",
    "한중",
    "남북",
    "북한",
    "미국",
    "중국",
    "일본",
    "영국",
    "독일",
    "인도",
    "호주",
    "대만",
    "베트남",
];

/// Ordinary words that begin like a surname, and two-syllable particles and
/// verb endings. Both come from mecab-ko-dic (Apache-2.0) through
/// `bench/external/build_words.py`; do not edit by hand.
static WORDS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| include_str!("words.txt").lines().collect());
static NOUNS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| include_str!("nouns.txt").lines().collect());
static ENDINGS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| include_str!("endings.txt").lines().collect());

/// Finds context-backed personal names.
///
/// One pass over word starts: each `surname + 1–2 syllables` candidate is
/// checked against the rules with cheap anchored tests, so the cost does
/// not grow with the size of the given-name table.
#[derive(Debug, Clone)]
pub struct NameDetector {
    surnames: HashSet<&'static str>,
    given: HashSet<&'static str>,
    /// [`OLDER_GIVEN`]: only behind a role (노숙자, 구분이)
    older_given: HashSet<&'static str>,
    stop_prefix: HashSet<&'static str>,
    stop_exact: HashSet<&'static str>,
    /// first characters of [`HONORIFICS`] and [`TITLES`]
    title_first: HashSet<char>,
    left_words: HashSet<&'static str>,
    roles: HashSet<&'static str>,
    known: HashSet<&'static str>,
    plain_surnames: HashSet<&'static str>,
    joined_titles: HashSet<&'static str>,
    weak_title: Regex,
    /// "님", "씨", or a title with 님: "고객님", "대표님"
    honored: Regex,
    syl_first: StdHashMap<char, f32, BuildHasherDefault<Fnv>>,
    syl_second: StdHashMap<char, f32, BuildHasherDefault<Fnv>>,
    /// label right before the candidate (anchored at the end of the window)
    label_before: Regex,
    /// honorific or title right after the candidate (anchored at the start)
    title_after: Regex,
    /// "(45)", "(45·회사원)", "(45세" right after the candidate
    age_after: Regex,
    /// "씨", " 씨", "모씨", "(33)씨" right after a bare surname
    ssi_after: Regex,
}

impl Default for NameDetector {
    fn default() -> Self {
        Self::new()
    }
}

fn is_hangul(c: char) -> bool {
    ('가'..='힣').contains(&c)
}

/// Bytes of preceding text searched for a label.
const LABEL_WINDOW: usize = 48;

impl NameDetector {
    /// Compile the rules.
    pub fn new() -> Self {
        Self {
            surnames: SURNAMES.split('|').collect(),
            given: GIVEN_NAMES.iter().copied().collect(),
            older_given: OLDER_GIVEN.split('|').collect(),
            roles: ROLES.split('|').collect(),
            known: KNOWN_WORDS.iter().copied().collect(),
            plain_surnames: PLAIN_SURNAMES.split('|').collect(),
            joined_titles: JOINED_TITLES.split('|').collect(),
            weak_title: Regex::new(&format!("^ (?:{WEAK_TITLES})(?:[^님]|$)"))
                .expect("valid regex"),
            honored: Regex::new(&format!("^ ?(?:님|씨|(?:{TITLES})님)")).expect("valid regex"),
            stop_prefix: STOP.iter().copied().collect(),
            stop_exact: STOP_WORDS.iter().chain(CRM_WORDS).copied().collect(),
            left_words: LEFT_WORDS.iter().copied().collect(),
            syl_first: SYL_FIRST.iter().copied().collect(),
            syl_second: SYL_SECOND.iter().copied().collect(),
            title_first: HONORIFICS
                .split('|')
                .chain(TITLES.split('|'))
                .filter_map(|t| t.chars().next())
                .collect(),
            label_before: Regex::new(&format!(
                r#"(?:^|[^가-힣])(?:{LABELS})["']?\s*[:：=]?\s*\[?["'(]?$"#
            ))
            .expect("valid regex"),
            title_after: Regex::new(&format!(r"^(?: ?(?:{HONORIFICS})| (?:{TITLES}))"))
                .expect("valid regex"),
            age_after: Regex::new(r"^\([0-9]{1,3}(?:[)·,]|세)").expect("valid regex"),
            ssi_after: Regex::new(r"^(?: ?모)?(?:\([0-9]{1,3}\))? ?씨").expect("valid regex"),
        }
    }

    fn stopword(&self, name: &str) -> bool {
        // "김모" = "a certain Kim": handled by the 씨 rule, which reports the surname
        let anonymous = name.chars().count() == 2 && name.ends_with('모');
        // a given name does not end in a case particle ("문의는", "이번에")
        let particle_end = name.ends_with(['는', '을', '를', '에', '로', '의']);
        let prefix = |n: usize| {
            name.char_indices()
                .nth(n)
                .is_some_and(|(i, _)| self.stop_prefix.contains(&name[..i]))
        };
        anonymous
            || particle_end
            || self.stop_exact.contains(name)
            || self.stop_prefix.contains(name)
            || prefix(2)
            || prefix(3)
    }

    /// Does the context make `text[start..end]` a name? Cheap character
    /// checks run before each regex, since most candidates are plain words.
    fn is_name(&self, text: &str, start: usize, end: usize, given: &str) -> bool {
        let rest = &text[end..];
        let next = rest.chars().next();
        let free_end = next.is_none_or(|c| !is_hangul(c) || PARTICLES.contains(c));
        let labeled = self.labeled(text, start);
        // "고객명: 이미숙": behind a label, a known given name outweighs the
        // stop word that the name begins with (이미)
        if labeled && next.is_none_or(|c| !is_hangul(c)) && self.given.contains(given) {
            return true;
        }
        if free_end && self.role_before(text, start) && self.fits_role(&text[start..end], given) {
            return true;
        }
        let name = &text[start..end];
        // "이경화님": evidence that only a person gets, enough for a string
        // that is also a rare dictionary word
        let honored = self.honored.is_match(rest)
            || labeled
                && text[..start]
                    .trim_end_matches([' ', '"', '\''])
                    .ends_with([':', '：', '=']);
        let person =
            honored || labeled || self.left_word(text, start) || self.age_after.is_match(rest);
        if self.ordinary(name, given, person, honored) {
            return false;
        }
        let context = (free_end && self.given.contains(given))
            || (free_end && self.syllable_score(given) > SYL_THRESHOLD)
            || self.left_word(text, start)
            || (next == Some('(') && self.age_after.is_match(rest))
            || (self.title_may_follow(rest)
                && self.titled(rest)
                && (!self.weak_title.is_match(rest) || self.looks_given(given)))
            // A quoted value is the whole name, or none: "신용조회" is no 신용조.
            || (labeled
                && (next.is_none_or(|c| !is_hangul(c)) || !text[..start].ends_with(['"', '\''])));
        context && !self.stopword(name)
    }

    /// Is `name` a dictionary word, or a word plus a particle or ending
    /// ("조정은", "하잖아")? A known given name after the surname wins, unless
    /// the whole string is in the dictionary or the word is an everyday noun.
    fn ordinary(&self, name: &str, given: &str, person: bool, honored: bool) -> bool {
        let words = &*WORDS;
        let job = name.ends_with(['장', '사', '원', '자', '임']);
        let mut ends = name.char_indices().map(|(i, _)| i).skip(1);
        let (second, third) = (ends.next(), ends.next());
        let Some(third) = third.filter(|_| ends.next().is_none()) else {
            // "지성", "유리": also given names, used as stage names
            return second.is_some()
                && !self.given.contains(name)
                && !self.older_given.contains(name)
                && if person {
                    // "기사님", "부장님" against "여명님", "연진님"
                    NOUNS.contains(name) || job
                } else {
                    words.contains(name)
                };
        };
        (words.contains(name) && !(person && self.looks_given(given) || honored && !job))
            || (!self.older_given.contains(given)
                && !(honored && !job)
                && NOUNS.contains(&name[..third])
                && name[third..].starts_with(|c| WORD_ENDINGS.contains(c)))
            || (!self.given.contains(given)
                && !self.older_given.contains(given)
                && !(honored && !job)
                && (ENDINGS.contains(given)
                    || (words.contains(&name[..third])
                        && name[third..].starts_with(|c| WORD_ENDINGS.contains(c)))))
    }

    /// Weak evidence that `given` is a given name, enough next to a title.
    fn looks_given(&self, given: &str) -> bool {
        self.given.contains(given)
            || self.older_given.contains(given)
            || self.syllable_score(given) > ROLE_THRESHOLD
    }

    /// Naive-Bayes log-odds that `surname + given` is a person, from the two
    /// syllables of a two-syllable given name. Learned from KLUE train.
    fn syllable_score(&self, given: &str) -> f32 {
        let mut it = given.chars();
        let (Some(a), Some(b), None) = (it.next(), it.next(), it.next()) else {
            return f32::NEG_INFINITY;
        };
        SYL_BIAS
            + self.syl_first.get(&a).copied().unwrap_or(SYL_UNSEEN)
            + self.syl_second.get(&b).copied().unwrap_or(SYL_UNSEEN)
    }

    /// The word right before the candidate (one space apart) marks a person:
    /// "배우 김태희", "가수 이지은".
    fn left_word(&self, text: &str, start: usize) -> bool {
        let Some(before) = text[..start].strip_suffix(' ') else {
            return false;
        };
        let word = before.rsplit(char::is_whitespace).next().unwrap_or(before);
        self.left_words.contains(word)
    }

    /// "고객 홍길동", "고객(홍길동)", "차주인 홍길동": a role right before.
    fn role_before(&self, text: &str, start: usize) -> bool {
        let before = text[..start].trim_end_matches([' ', ':', '(']);
        if start - before.len() > 3 || before.len() == start {
            return false;
        }
        let word = before.rsplit(|c| !is_hangul(c)).next().unwrap_or(before);
        self.roles.contains(word)
            || word
                .strip_suffix(['인', '님'])
                .is_some_and(|w| self.roles.contains(w))
    }

    /// Is `name` more likely a person than the noun that also follows a role?
    fn fits_role(&self, name: &str, given: &str) -> bool {
        if self.given.contains(given) || self.older_given.contains(given) {
            return !self.stop_exact.contains(name);
        }
        if self.stopword(name) || (WORDS.contains(name) && name.chars().count() < 4) {
            return false;
        }
        // "정보를", "한도로": a known noun and a particle
        let last = name.char_indices().next_back().map_or(0, |(i, _)| i);
        let inflected = self.known.contains(&name[..last])
            && name[last..].starts_with(|c| PARTICLES.contains(c) || NOUN_ENDINGS.contains(c));
        let known = inflected || self.known.contains(name);
        self.syllable_score(given)
            > if known {
                ROLE_KNOWN_THRESHOLD
            } else {
                ROLE_THRESHOLD
            }
    }

    fn title_may_follow(&self, rest: &str) -> bool {
        let mut it = rest.chars();
        match it.next() {
            Some(' ') => it.next().is_some_and(|c| self.title_first.contains(&c)),
            Some(c) => self.title_first.contains(&c),
            None => false,
        }
    }

    fn titled(&self, rest: &str) -> bool {
        self.title_after.find(rest).is_some_and(|m| {
            // "고객" in "고객센터" is not a title
            rest[m.end()..]
                .chars()
                .next()
                .is_none_or(|c| !is_hangul(c) || PARTICLES.contains(c))
        })
    }

    fn labeled(&self, text: &str, start: usize) -> bool {
        let before =
            text[..start].trim_end_matches([' ', '\t', ':', '：', '=', '(', '"', '\'', '[']);
        if !before
            .chars()
            .next_back()
            .is_some_and(|c| LABEL_LAST.contains(c))
        {
            return false;
        }
        let mut from = start.saturating_sub(LABEL_WINDOW);
        while !text.is_char_boundary(from) {
            from += 1;
        }
        self.label_before.is_match(&text[from..start])
    }

    /// Does `label`, put before a value, announce a name?
    pub(crate) fn is_label(&self, label: &str) -> bool {
        label.ends_with(|c| LABEL_LAST.contains(c))
            && self.label_before.is_match(&format!("{label}: "))
    }

    /// Byte ranges of names in `text`, sorted, non-overlapping.
    pub fn find(&self, text: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut prev: Option<char> = None;
        let mut skip_until = 0;
        for (i, c) in text.char_indices() {
            let at_word_start = !prev.is_some_and(is_hangul);
            prev = Some(c);
            if i < skip_until || !at_word_start || !is_hangul(c) {
                continue;
            }
            if let Some(end) = self.match_at(text, i) {
                out.push((i, end));
                skip_until = end;
            }
        }
        out
    }

    fn match_at(&self, text: &str, i: usize) -> Option<usize> {
        // byte offsets of the ends of the first 1..=4 Hangul syllables
        let mut ends = [0usize; 4];
        let mut n = 0;
        for (o, c) in text[i..].char_indices().take(4) {
            if !is_hangul(c) {
                break;
            }
            ends[n] = i + o + c.len_utf8();
            n += 1;
        }
        for slen in [2, 1] {
            if n < slen || !self.surnames.contains(&text[i..ends[slen - 1]]) {
                continue;
            }
            let s_end = ends[slen - 1];
            for glen in [2, 1] {
                if n >= slen + glen {
                    let end = ends[slen + glen - 1];
                    if self.is_name(text, i, end, &text[s_end..end]) {
                        return Some(end);
                    }
                }
            }
            // bare surname + space + title: "박 대통령", "김 의원"
            let surname_only_end = text[s_end..].chars().next().is_none_or(|c| !is_hangul(c));
            if slen == 1
                && surname_only_end
                && text[s_end..].starts_with(' ')
                && self.title_may_follow(&text[s_end..])
                && self.titled(&text[s_end..])
                && !matches!(
                    &text[i..s_end],
                    "이" | "그" | "저" | "전" | "현" | "고" | "모"
                )
                && (self.plain_surnames.contains(&text[i..s_end])
                    || !self.weak_title.is_match(&text[s_end..]))
            {
                return Some(s_end);
            }
            // surname + title in one word: "최과장님", "김대리가"
            if slen == 1 && n >= 3 && CLEAR_SURNAMES.contains(&text[i..s_end]) {
                let title = &text[s_end..ends[2]];
                let next = text[ends[2]..].chars().next();
                if self.joined_titles.contains(title)
                    && next.is_none_or(|c| !is_hangul(c) || PARTICLES.contains(c))
                {
                    return Some(s_end);
                }
            }
            // bare surname + 씨 / 모씨 ("모씨" alone means "someone")
            let after = text[s_end..].chars().next();
            if slen == 1
                && matches!(after, Some(' ' | '모' | '(' | '씨'))
                && &text[i..s_end] != "모"
                && self.ssi_after.is_match(&text[s_end..])
            {
                return Some(s_end);
            }
        }
        None
    }
}

/// Last characters of the [`LABELS`].
const LABEL_LAST: &str = "명름함자주인분람eE";

/// FNV-1a: the sets hold short Hangul strings looked up once per word, where
/// SipHash's DoS resistance buys nothing (the tables are fixed at build time)
/// and costs a few percent of total scan time.
#[derive(Default, Clone, Copy)]
struct Fnv(u64);

impl Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 {
            0xcbf2_9ce4_8422_2325
        } else {
            self.0
        };
        for &b in bytes {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h;
    }
}

type HashSet<T> = StdHashSet<T, BuildHasherDefault<Fnv>>;

/// Minimum [`NameDetector::syllable_score`] for a bare name (chosen on the
/// KLUE train split: about 0.95 precision on held-out train sentences).
const SYL_THRESHOLD: f32 = 1.0;

/// First syllables of particles / suffixes that may follow a bare name.
const PARTICLES: &str = "이가은는을를의와과도에한랑만께씨님측으";

/// More endings that turn a two-syllable noun into a three-syllable word.
const NOUN_ENDINGS: &str = "로들적화형별";

#[cfg(test)]
mod tests {
    use super::*;

    fn names(text: &str) -> Vec<&str> {
        NameDetector::new()
            .find(text)
            .into_iter()
            .map(|(s, e)| &text[s..e])
            .collect()
    }

    #[test]
    fn labels_titles_and_ages() {
        assert_eq!(names("성명: 홍길동, 연락처 없음"), vec!["홍길동"]);
        assert_eq!(names("예금주 김민지로 입금"), vec!["김민지"]);
        assert_eq!(names("홍길동 고객님의 연체 내역"), vec!["홍길동"]);
        assert_eq!(names("남궁민수 과장에게 전달"), vec!["남궁민수"]);
        assert_eq!(names("회사원 이철수(45)씨가"), vec!["이철수"]);
        assert_eq!(names("경찰은 박씨의 딸과 김모(33)씨를"), vec!["박", "김"]);
    }

    #[test]
    fn a_role_in_a_banking_sentence_introduces_a_name() {
        for (text, name) in [
            ("고객 홍길동의 연체 사유를 요약해 줘", "홍길동"),
            ("해당 고객(홍길동)에게 안내", "홍길동"),
            ("차주 홍길동은 3개월 연체 중", "홍길동"),
            ("보증인인 홍길동과 통화함", "홍길동"),
            ("민원인: 홍길동", "홍길동"),
            ("고객 이영자의 계좌", "이영자"),
        ] {
            assert_eq!(names(text), vec![name], "{text}");
        }
    }

    #[test]
    fn words_after_a_role_are_not_names() {
        for text in [
            "고객 정보를 요약해 줘",
            "고객 성명과 연락처",
            "고객 이탈률이 높다",
            "고객 유효성을 확인",
            "회원 전용의 상품",
            "직원 이메일을 확인",
            "고객 연소득은 얼마인가",
            "고객 하소연이 많다",
            "차주 한도를 조회",
            "잠재고객 유치",
        ] {
            assert!(names(text).is_empty(), "{text}: {:?}", names(text));
        }
    }

    #[test]
    fn common_words_are_not_names() {
        assert!(names("정부 대표단이 도착했다").is_empty());
        assert!(names("한국 대표 선수").is_empty());
        assert!(names("이번 사장 인사").is_empty());
        assert!(names("총무부장님").is_empty()); // not at a word start
    }

    #[test]
    fn an_everyday_noun_before_market_or_customer_is_not_a_name() {
        for text in [
            "원자재 시장의 변동",
            "부동산 시장은 하락",
            "고수익 상품과 고소득 고객",
            "신규 고객, 주택 시장, 금 시장",
            "금리 조정은 다음 달",
            "가격이 상승하는 시기",
            "담당 기사님과 부장님께",
            "형이라 하잖아",
        ] {
            assert!(names(text).is_empty(), "{text}: {:?}", names(text));
        }
        assert_eq!(names("박원순 시장은"), vec!["박원순"]);
        assert_eq!(names("김정은 고객"), vec!["김정은"]);
        assert_eq!(names("박 시장과 최과장님"), vec!["박", "최"]);
        assert_eq!(names("박주비 고객님, 안녕하세요"), vec!["박주비"]);
        assert_eq!(names("성명: 국유은"), vec!["국유은"]);
        assert_eq!(names("연진님, 이경화님"), vec!["연진", "이경화"]);
    }
}
