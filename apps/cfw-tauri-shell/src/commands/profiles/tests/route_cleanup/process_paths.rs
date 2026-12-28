//! Independent expected exits for the Windows process spelling matrix.
//! Keep visually similar names as distinct files (including decomposed é).
use std::net::Ipv4Addr;

use crate::subscription_import::import_subscription_document;
use cfw_singbox_config::ValidatedSingBoxProfile;
use serde_json::json;

const FIRST: &str = "组甲 β [一]";
const SECOND: &str = "组乙 β [二]";
const IMAGE: &str = "café[1]+(分流).exe";
const DECOMPOSED: &str = "cafe\u{301}[1]+(分流).exe";
const FOLDS: [(&str, &str, &str); 5] = [
    ("k", "K", "K"),
    ("s", "S", "ſ"),
    ("σ", "Σ", "ς"),
    ("å", "Å", "Å"),
    ("μ", "Μ", "µ"),
];

pub(super) struct Plan {
    pub name: &'static str,
    pub files: Vec<String>,
    pub exits: &'static str,
    rules: Vec<Rule>,
}

enum Rule {
    Path(String, char),
    Name(String, char),
}

fn paths(root: &str) -> Vec<Plan> {
    use Rule::*;
    let files = vec![
        format!(r"{FIRST}\{IMAGE}"),
        format!(r"{SECOND}\{IMAGE}"),
        format!(r"{FIRST}\{DECOMPOSED}"),
    ];
    let path = |i: usize| format!(r"{root}\{}", files[i]);
    let plan = |name, exits, rules| Plan {
        name,
        files: files.clone(),
        exits,
        rules,
    };
    let pair = |name, map: fn(String) -> String| {
        plan(
            name,
            "ABP",
            vec![Path(map(path(0)), 'A'), Path(map(path(1)), 'B')],
        )
    };
    let mut plans = vec![
        pair("exact", |p| p),
        pair("drive", |mut p| {
            p[..1].make_ascii_lowercase();
            p
        }),
        pair("latin_ascii", |p| p.replace("café", "CAFé")),
        pair("accent", |p| p.replace("café", "cafÉ")),
        pair("greek_folder", |p| p.replace('β', "Β")),
        pair("all_upper", |p| p.to_uppercase()),
        plan("name_exact", "BBP", vec![Name(IMAGE.into(), 'B')]),
        plan(
            "name_latin_ascii",
            "BBP",
            vec![Name(IMAGE.replace("café", "CAFé"), 'B')],
        ),
        plan(
            "name_accent",
            "BBP",
            vec![Name(IMAGE.replace("café", "cafÉ"), 'B')],
        ),
        plan("decomposed", "PPB", vec![Path(path(2), 'B')]),
        plan(
            "priority",
            "ABP",
            vec![
                Path(path(0).replace("café", "cafÉ"), 'A'),
                Name(IMAGE.into(), 'B'),
            ],
        ),
        plan(
            "missing_folder",
            "PPP",
            vec![Path(format!(r"{root}\不存在\{IMAGE}"), 'B')],
        ),
        plan("near_name", "PPP", vec![Name(IMAGE[1..].into(), 'B')]),
        plan(
            "literal_meta",
            "PPP",
            vec![Name(IMAGE.replace(".exe", ".ex."), 'B')],
        ),
        plan(
            "distinct_paths",
            "APB",
            vec![Path(path(2), 'B'), Path(path(0), 'A')],
        ),
    ];
    for (name, is_path, alias) in [
        ("process_path_exact", true, false),
        ("process_path_alias", true, true),
        ("process_name_exact", false, false),
        ("process_name_alias", false, true),
    ] {
        let mut files = Vec::new();
        let mut rules = Vec::new();
        for (i, (lower, upper, similar)) in FOLDS.iter().enumerate() {
            let image = |key: &str| format!("demo{i}-{key}[1]+.exe");
            for (file, spelling, exit) in [
                (*lower, if alias { *upper } else { *lower }, 'A'),
                (*similar, *similar, 'B'),
            ] {
                files.push(format!(r"{FIRST}\{}", image(file)));
                rules.push(if is_path {
                    Path(format!(r"{root}\{FIRST}\{}", image(spelling)), exit)
                } else {
                    Name(image(spelling), exit)
                });
            }
        }
        plans.push(Plan {
            name,
            files,
            rules,
            exits: "ABABABABAB",
        });
    }
    plans
}

impl Plan {
    pub fn profile(&self, clash: bool, ip: Ipv4Addr, ports: [u16; 3]) -> ValidatedSingBoxProfile {
        let nodes = ["A", "B", "Fallback"].into_iter().zip(ports);
        let rules = self.rules.iter().map(|r| match r {
            Rule::Path(name, to) => ("process_path", "PROCESS-PATH", name, to),
            Rule::Name(name, to) => ("process_name", "PROCESS-NAME", name, to),
        });
        if clash {
            let mut doc = String::from("proxies:\n");
            for (name, port) in nodes {
                doc += &format!("  - {{name: {name}, type: socks5, server: {ip}, port: {port}}}\n");
            }
            doc += "proxy-groups:\n  - {name: PROXY, type: select, proxies: [Fallback]}\nrules:\n";
            for (_, kind, value, to) in rules {
                doc += &format!(
                    "  - {}\n",
                    serde_json::to_string(&format!("{kind},{value},{to}")).unwrap()
                );
            }
            doc += "  - MATCH,PROXY\n";
            import_subscription_document(&doc).unwrap().profile
        } else {
            let mut outbounds = nodes
                .map(
                    |(tag, port)| json!({"type":"socks5","tag":tag,"server":ip,"server_port":port}),
                )
                .collect::<Vec<_>>();
            outbounds.push(json!({"type":"selector","tag":"PROXY","outbounds":["Fallback"],"default":"Fallback"}));
            let rules = rules
                .map(|(kind, _, value, to)| json!({"type":kind,"value":value,"outbound":to}))
                .collect::<Vec<_>>();
            ValidatedSingBoxProfile::parse(
                &json!({"outbounds":outbounds,"route":{"rules":rules,"final":"PROXY"}}).to_string(),
            )
            .unwrap()
        }
    }
}

#[test]
fn process_matrix_import_and_projection() {
    use cfw_singbox_config::{EngineSettings, ProjectionMode};
    let mut n = 0;
    for plan in paths(r"C:\CFW Regression") {
        assert_eq!(plan.files.len(), plan.exits.len());
        let project = |clash| {
            let profile = plan.profile(clash, Ipv4Addr::new(10, 0, 0, 3), [5001, 5002, 5003]);
            let projection = profile
                .project(
                    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                    ProjectionMode::LocalProxy,
                    &EngineSettings::default(),
                )
                .unwrap();
            let doc: serde_json::Value = serde_json::from_str(projection.as_json()).unwrap();
            let actual = doc["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r.get("process_path").is_some() || r.get("process_name").is_some())
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(actual.len(), plan.rules.len());
            actual
        };
        assert_eq!(project(false), project(true), "{}", plan.name);
        n += plan.files.len() * 4;
    }
    assert_eq!(n, 340);
    println!("Verified 19 process policies through JSON and Clash imports");
}

#[cfg(windows)]
mod windows;
