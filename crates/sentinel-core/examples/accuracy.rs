//! Checks the vulnerability matching against real published records and known answers.
//! `npm run accuracy` downloads the records first. See TESTING.md.
//! cargo run -p sentinel-core --example accuracy -- <folder with records> <file with cases>
use sentinel_core::{
    engines::vuln,
    model::{Application, Confidence},
};
use std::{collections::HashMap, fs, path::Path, process::exit};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (dir, cases) = (args.next().ok_or("give the folder with the records")?, args.next().ok_or("give the file with the cases")?);
    let mut records: HashMap<String, Vec<vuln::Cve>> = HashMap::new();
    let (mut total, mut wrong) = (0, 0);
    // Number and mistakes for: affected versions, unaffected versions, software without coverage, known gaps.
    let mut tally = [(0usize, 0usize); 4];
    for line in fs::read_to_string(cases)?.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let [name, publisher, version, want] = line.split('|').collect::<Vec<_>>()[..] else { return Err(format!("not a case: {line}").into()) };
        let app = Application { name: name.into(), publisher: Some(publisher.into()), version: Some(version.into()), source: "desktop".into(), ..Default::default() };
        let mut sure: Vec<String> = vec![];
        let product = vuln::identify(&app);
        if let Some(pm) = &product {
            let installed = vuln::comparable_version(pm, &app);
            for id in std::iter::once((&pm.vendor, &pm.product)).chain(pm.also.iter().map(|(v, p)| (v, p))) {
                let file = format!("{}__{}.json", id.0, id.1.replace('\\', ""));
                if !records.contains_key(&file) {
                    let text = fs::read_to_string(Path::new(&dir).join(&file)).map_err(|e| format!("{file}: {e}"))?;
                    records.insert(file.clone(), vuln::parse_nvd(&serde_json::from_str(&text)?));
                }
                sure.extend(records[&file].iter().filter(|c| vuln::affects(c, pm, installed.as_deref()).is_some_and(|a| a.confidence > Confidence::Low)).map(|c| c.id.clone()));
            }
        }
        let ok = match want {
            "unknown" => product.is_none(),
            "none" => product.is_some() && sure.is_empty(),
            "any" => !sure.is_empty(),
            w if w.starts_with("not ") => product.is_some() && !sure.iter().any(|s| *s == w[4..]),
            // A gap that closes is good news, but the list then needs a change.
            w if w.starts_with("gap ") => !sure.iter().any(|s| *s == w[4..]),
            cve => sure.iter().any(|s| s == cve),
        };
        total += 1;
        wrong += usize::from(!ok);
        let kind = match want {
            "unknown" => 2,
            w if w.starts_with("gap ") => 3,
            "none" => 1,
            w if w.starts_with("not ") => 1,
            _ => 0,
        };
        tally[kind].0 += 1;
        tally[kind].1 += usize::from(!ok);
        println!(
            "{} {name} {version}: expected {want}, found {}{}",
            if ok { "ok   " } else { "WRONG" },
            sure.len(),
            if ok || sure.is_empty() { String::new() } else { format!(" ({})", sure[..sure.len().min(5)].join(", ")) }
        );
    }
    let [(affected, missed), (clean, alarms), (unknown, claimed), (gaps, _)] = tally;
    println!("Missed problems (false negatives): {missed} of {affected}, and {gaps} known gaps in the public records");
    println!("False alarms (false positives): {alarms} of {clean}");
    println!("Claimed to know what it does not cover: {claimed} of {unknown}");
    println!("{} of {total} as expected", total - wrong);
    exit(i32::from(wrong > 0))
}
