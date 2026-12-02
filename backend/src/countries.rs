/// Canonical 76+ country catalog with localized names in Russian, English, and Chinese
/// (matching Vectra Connect's mandatory RU / EN / ZH language rules and AI Exit Guard's RU UI).

#[derive(Debug, Clone, Copy)]
pub struct CountryInfo {
    pub iso2: &'static str,
    pub ru: &'static str,
    pub en: &'static str,
    pub zh: &'static str,
}

/// Top-priority countries pinned first in the selector (matching AI Exit Guard's original top 7).
pub const PRIORITY_COUNTRIES: &[&str] = &["NL", "DE", "US", "FI", "GB", "SG", "JP"];

pub const COUNTRIES: &[CountryInfo] = &[
    CountryInfo { iso2: "AE", ru: "ОАЭ", en: "United Arab Emirates", zh: "阿联酋" },
    CountryInfo { iso2: "AL", ru: "Албания", en: "Albania", zh: "阿尔巴尼亚" },
    CountryInfo { iso2: "AR", ru: "Аргентина", en: "Argentina", zh: "阿根廷" },
    CountryInfo { iso2: "AT", ru: "Австрия", en: "Austria", zh: "奥地利" },
    CountryInfo { iso2: "AU", ru: "Австралия", en: "Australia", zh: "澳大利亚" },
    CountryInfo { iso2: "BD", ru: "Бангладеш", en: "Bangladesh", zh: "孟加拉国" },
    CountryInfo { iso2: "BE", ru: "Бельгия", en: "Belgium", zh: "比利时" },
    CountryInfo { iso2: "BG", ru: "Болгария", en: "Bulgaria", zh: "保加利亚" },
    CountryInfo { iso2: "BR", ru: "Бразилия", en: "Brazil", zh: "巴西" },
    CountryInfo { iso2: "CA", ru: "Канада", en: "Canada", zh: "加拿大" },
    CountryInfo { iso2: "CH", ru: "Швейцария", en: "Switzerland", zh: "瑞士" },
    CountryInfo { iso2: "CL", ru: "Чили", en: "Chile", zh: "智利" },
    CountryInfo { iso2: "CN", ru: "Китай", en: "China", zh: "中国" },
    CountryInfo { iso2: "CO", ru: "Колумбия", en: "Colombia", zh: "哥伦比亚" },
    CountryInfo { iso2: "CZ", ru: "Чехия", en: "Czechia", zh: "捷克" },
    CountryInfo { iso2: "DE", ru: "Германия", en: "Germany", zh: "德国" },
    CountryInfo { iso2: "DK", ru: "Дания", en: "Denmark", zh: "丹麦" },
    CountryInfo { iso2: "DZ", ru: "Алжир", en: "Algeria", zh: "阿尔及利亚" },
    CountryInfo { iso2: "EC", ru: "Эквадор", en: "Ecuador", zh: "厄瓜多尔" },
    CountryInfo { iso2: "EE", ru: "Эстония", en: "Estonia", zh: "爱沙尼亚" },
    CountryInfo { iso2: "EG", ru: "Египет", en: "Egypt", zh: "埃及" },
    CountryInfo { iso2: "ES", ru: "Испания", en: "Spain", zh: "西班牙" },
    CountryInfo { iso2: "FI", ru: "Финляндия", en: "Finland", zh: "芬兰" },
    CountryInfo { iso2: "FR", ru: "Франция", en: "France", zh: "法国" },
    CountryInfo { iso2: "GB", ru: "Великобритания", en: "United Kingdom", zh: "英国" },
    CountryInfo { iso2: "GE", ru: "Грузия", en: "Georgia", zh: "格鲁吉亚" },
    CountryInfo { iso2: "GH", ru: "Гана", en: "Ghana", zh: "加纳" },
    CountryInfo { iso2: "GR", ru: "Греция", en: "Greece", zh: "希腊" },
    CountryInfo { iso2: "GT", ru: "Гватемала", en: "Guatemala", zh: "危地马拉" },
    CountryInfo { iso2: "HK", ru: "Гонконг", en: "Hong Kong", zh: "中国香港" },
    CountryInfo { iso2: "HN", ru: "Гондурас", en: "Honduras", zh: "洪都拉斯" },
    CountryInfo { iso2: "HR", ru: "Хорватия", en: "Croatia", zh: "克罗地亚" },
    CountryInfo { iso2: "HU", ru: "Венгрия", en: "Hungary", zh: "匈牙利" },
    CountryInfo { iso2: "ID", ru: "Индонезия", en: "Indonesia", zh: "印度尼西亚" },
    CountryInfo { iso2: "IE", ru: "Ирландия", en: "Ireland", zh: "爱尔兰" },
    CountryInfo { iso2: "IL", ru: "Израиль", en: "Israel", zh: "以色列" },
    CountryInfo { iso2: "IN", ru: "Индия", en: "India", zh: "印度" },
    CountryInfo { iso2: "IT", ru: "Италия", en: "Italy", zh: "意大利" },
    CountryInfo { iso2: "JP", ru: "Япония", en: "Japan", zh: "日本" },
    CountryInfo { iso2: "KE", ru: "Кения", en: "Kenya", zh: "肯尼亚" },
    CountryInfo { iso2: "KH", ru: "Камбоджа", en: "Cambodia", zh: "柬埔寨" },
    CountryInfo { iso2: "KR", ru: "Южная Корея", en: "South Korea", zh: "韩国" },
    CountryInfo { iso2: "KZ", ru: "Казахстан", en: "Kazakhstan", zh: "哈萨克斯坦" },
    CountryInfo { iso2: "LK", ru: "Шри-Ланка", en: "Sri Lanka", zh: "斯里兰卡" },
    CountryInfo { iso2: "LT", ru: "Литва", en: "Lithuania", zh: "立陶宛" },
    CountryInfo { iso2: "LV", ru: "Латвия", en: "Latvia", zh: "拉脱维亚" },
    CountryInfo { iso2: "MA", ru: "Марокко", en: "Morocco", zh: "摩洛哥" },
    CountryInfo { iso2: "MD", ru: "Молдова", en: "Moldova", zh: "摩尔多瓦" },
    CountryInfo { iso2: "MT", ru: "Мальта", en: "Malta", zh: "马耳他" },
    CountryInfo { iso2: "MX", ru: "Мексика", en: "Mexico", zh: "墨西哥" },
    CountryInfo { iso2: "MY", ru: "Малайзия", en: "Malaysia", zh: "马来西亚" },
    CountryInfo { iso2: "NG", ru: "Нигерия", en: "Nigeria", zh: "尼日利亚" },
    CountryInfo { iso2: "NL", ru: "Нидерланды", en: "Netherlands", zh: "荷兰" },
    CountryInfo { iso2: "NO", ru: "Норвегия", en: "Norway", zh: "挪威" },
    CountryInfo { iso2: "NZ", ru: "Новая Зеландия", en: "New Zealand", zh: "新西兰" },
    CountryInfo { iso2: "PE", ru: "Перу", en: "Peru", zh: "秘鲁" },
    CountryInfo { iso2: "PH", ru: "Филиппины", en: "Philippines", zh: "菲律宾" },
    CountryInfo { iso2: "PK", ru: "Пакистан", en: "Pakistan", zh: "巴基斯坦" },
    CountryInfo { iso2: "PL", ru: "Польша", en: "Poland", zh: "波兰" },
    CountryInfo { iso2: "PT", ru: "Португалия", en: "Portugal", zh: "葡萄牙" },
    CountryInfo { iso2: "QA", ru: "Катар", en: "Qatar", zh: "卡塔尔" },
    CountryInfo { iso2: "RO", ru: "Румыния", en: "Romania", zh: "罗马尼亚" },
    CountryInfo { iso2: "RS", ru: "Сербия", en: "Serbia", zh: "塞尔维亚" },
    CountryInfo { iso2: "SA", ru: "Саудовская Аравия", en: "Saudi Arabia", zh: "沙特阿拉伯" },
    CountryInfo { iso2: "SE", ru: "Швеция", en: "Sweden", zh: "瑞典" },
    CountryInfo { iso2: "SG", ru: "Сингапур", en: "Singapore", zh: "新加坡" },
    CountryInfo { iso2: "SK", ru: "Словакия", en: "Slovakia", zh: "斯洛伐克" },
    CountryInfo { iso2: "TH", ru: "Таиланд", en: "Thailand", zh: "泰国" },
    CountryInfo { iso2: "TR", ru: "Турция", en: "Turkey", zh: "土耳其" },
    CountryInfo { iso2: "TW", ru: "Тайвань", en: "Taiwan", zh: "中国台湾" },
    CountryInfo { iso2: "UA", ru: "Украина", en: "Ukraine", zh: "乌克兰" },
    CountryInfo { iso2: "US", ru: "США", en: "United States", zh: "美国" },
    CountryInfo { iso2: "UZ", ru: "Узбекистан", en: "Uzbekistan", zh: "乌兹别克斯坦" },
    CountryInfo { iso2: "VE", ru: "Венесуэла", en: "Venezuela", zh: "委内瑞拉" },
    CountryInfo { iso2: "VN", ru: "Вьетнам", en: "Vietnam", zh: "越南" },
    CountryInfo { iso2: "ZA", ru: "ЮАР", en: "South Africa", zh: "南非" },
];

pub fn lookup_iso2(code: &str) -> Option<&'static CountryInfo> {
    let norm = code.trim().to_ascii_uppercase();
    let norm = if norm == "UK" { "GB" } else { norm.as_str() };
    COUNTRIES.iter().find(|c| c.iso2 == norm)
}

/// Resolve any user/client input ("Нидерланды", "NL", "Netherlands", "UK", "United Kingdom", "荷兰")
/// into a canonical ISO-3166 alpha-2 code.
pub fn resolve_to_iso2(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() == 2 && trimmed.is_ascii() {
        let up = trimmed.to_ascii_uppercase();
        let canonical = if up == "UK" { "GB".to_string() } else { up };
        return Some(canonical);
    }
    let lower = trimmed.to_lowercase();
    // Common aliases
    match lower.as_str() {
        "голландия" | "holland" => return Some("NL".to_string()),
        "англия" | "британия" | "uk" => return Some("GB".to_string()),
        "америка" | "usa" | "united states of america" => return Some("US".to_string()),
        "эмираты" | "uae" => return Some("AE".to_string()),
        "корея" | "korea" | "republic of korea" => return Some("KR".to_string()),
        "чешская республика" | "czech republic" => return Some("CZ".to_string()),
        "turkiye" | "türkiye" => return Some("TR".to_string()),
        _ => {}
    }
    for c in COUNTRIES {
        if c.ru.to_lowercase() == lower
            || c.en.to_lowercase() == lower
            || c.zh == trimmed
        {
            return Some(c.iso2.to_string());
        }
    }
    None
}

pub fn display_ru(iso2: &str) -> String {
    lookup_iso2(iso2)
        .map(|c| c.ru.to_string())
        .unwrap_or_else(|| iso2.to_uppercase())
}

pub fn display_en(iso2: &str) -> String {
    lookup_iso2(iso2)
        .map(|c| c.en.to_string())
        .unwrap_or_else(|| iso2.to_uppercase())
}

pub fn display_zh(iso2: &str) -> String {
    lookup_iso2(iso2)
        .map(|c| c.zh.to_string())
        .unwrap_or_else(|| iso2.to_uppercase())
}

pub fn sort_key(iso2: &str) -> (usize, String) {
    let up = iso2.to_ascii_uppercase();
    if let Some(pos) = PRIORITY_COUNTRIES.iter().position(|p| *p == up) {
        (pos, display_ru(&up))
    } else {
        (PRIORITY_COUNTRIES.len() + 1, display_ru(&up))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_ru_en_zh_and_iso2() {
        assert_eq!(resolve_to_iso2("Нидерланды").as_deref(), Some("NL"));
        assert_eq!(resolve_to_iso2("nl").as_deref(), Some("NL"));
        assert_eq!(resolve_to_iso2("United Kingdom").as_deref(), Some("GB"));
        assert_eq!(resolve_to_iso2("UK").as_deref(), Some("GB"));
        assert_eq!(resolve_to_iso2("США").as_deref(), Some("US"));
        assert_eq!(resolve_to_iso2("日本").as_deref(), Some("JP"));
        assert_eq!(resolve_to_iso2("Казахстан").as_deref(), Some("KZ"));
    }

    #[test]
    fn priority_countries_sort_first() {
        let mut codes = vec!["AL", "US", "NL", "KZ", "DE", "JP"];
        codes.sort_by_key(|c| sort_key(c));
        assert_eq!(codes, vec!["NL", "DE", "US", "JP", "AL", "KZ"]);
    }
}
