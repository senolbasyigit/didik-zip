use didik_zip::{Archive, Options};

fn check(file: &[u8], expected: &[&str]) {
    let zip = Archive::parse(file).unwrap();
    assert_eq!(zip.warnings(), []);
    let options = Options {
        verify: true,
        ..Options::default()
    };
    let report = zip.findings(&options);
    let ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
    assert_eq!(ids, expected);
    assert_eq!(report.warnings, []);
    let b = zip
        .entries()
        .iter()
        .find(|e| e.name.ends_with("b.txt"))
        .unwrap();
    let text = zip.read(b, 1 << 16).unwrap();
    assert_eq!(text, b"the same line again\n".repeat(200));
}

#[test]
fn archives_from_ordinary_tools() {
    check(include_bytes!("data/python.zip"), &[]);
    check(include_bytes!("data/java.jar"), &[]);
    check(include_bytes!("data/libarchive.zip"), &[]);
    check(
        include_bytes!("data/powershell.zip"),
        &["backslash-in-name"],
    );
}
