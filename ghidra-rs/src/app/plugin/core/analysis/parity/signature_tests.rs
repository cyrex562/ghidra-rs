use super::*;

const SIGNATURES: &str = "# ghidra 12.2 x\n# entry\tname\tsignature_source\tprototype\n\
00401000\t_init\tIMPORTED\tint __stdcall _init(EVP_PKEY_CTX * ctx)\n\
00401070\t_start\tDEFAULT\tundefined processEntry _start(void)\n\
external:00000002\tprintf\tIMPORTED\tint printf(char * __format, ...)\n";

fn row(entry: &str, name: &str, source: &str, prototype: &str) -> SignatureRow {
    SignatureRow { entry: entry.into(), name: name.into(), source: source.into(), prototype: prototype.into() }
}

#[test]
fn signatures_parse_in_file_order_with_external_entries() {
    let rows = parse_signatures_tsv(SIGNATURES).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0], row("00401000", "_init", "IMPORTED", "int __stdcall _init(EVP_PKEY_CTX * ctx)"));
    assert_eq!(rows[2].entry, "external:00000002");
    assert_eq!(rows[2].prototype, "int printf(char * __format, ...)");
}

#[test]
fn a_signature_row_with_the_wrong_column_count_is_an_error() {
    let error = parse_signatures_tsv("00401000\t_init\tIMPORTED\n").unwrap_err();
    assert_eq!(error.line, 1);
    assert!(error.message.contains("expected 4 columns"), "{}", error.message);
}

#[test]
fn identical_signatures_have_an_empty_diff() {
    let rows = parse_signatures_tsv(SIGNATURES).unwrap();
    assert!(diff_signatures(&rows, &rows).is_empty());
}

#[test]
fn the_diff_reports_missing_extra_and_mismatched_rows() {
    let golden = parse_signatures_tsv(SIGNATURES).unwrap();
    let ours = vec![
        row("00401000", "_init", "DEFAULT", "undefined _init(void)"),
        row("00401070", "_start", "DEFAULT", "undefined processEntry _start(void)"),
        row("00401090", "extra", "DEFAULT", "undefined extra(void)"),
    ];
    let diff = diff_signatures(&golden, &ours);
    assert_eq!(diff.missing, vec!["external:00000002".to_string()]);
    assert_eq!(diff.extra, vec!["00401090".to_string()]);
    assert_eq!(
        diff.mismatched["00401000"],
        vec![
            SignatureMismatch::Source { golden: "IMPORTED".into(), ours: "DEFAULT".into() },
            SignatureMismatch::Prototype {
                golden: "int __stdcall _init(EVP_PKEY_CTX * ctx)".into(),
                ours: "undefined _init(void)".into()
            },
        ]
    );
    assert_eq!(diff.mismatched.len(), 1);
    assert!(!diff.is_empty());
}
