#![forbid(unsafe_code)]

use didik_core::{Json, Span, cli, text};
use didik_zip::extract::{self, Outcome};
use didik_zip::{Archive, Entry, Options, Report, Severity, Warning, extra::DateTime, method_name};
use std::fmt::Write;
use std::path::Path;
use std::process::ExitCode;

const TOOL: &str = "didik-zip";
const HELP: &str = "\
Shows what a ZIP file hides.

Usage: didik-zip <file> [options]

Without options: lists the entries and counts the findings.

  --findings         Show what readers disagree about, what is hidden and
                     what is dangerous to extract
  --verify           Also unpack every entry in memory and check size and CRC
  --extract DIR      Unpack below DIR. Never replaces files, follows no links,
                     refuses unsafe names
  --json             Everything as JSON
  --fail-on LEVEL    Exit with 1 on findings of this level or higher:
                     info, low, medium, high
  --per-kind N       Most findings to show of each kind (default 5, JSON 100)
  --max-output N     Most bytes to unpack in total (default 1073741824)
  --max-size N       Largest file to read (default 4294967296)
  --help, --version

Offsets are hexadecimal, counted from the start of the file, and followed by
the number of bytes.

Exit codes: 0 read successfully, 1 only with --fail-on, 2 the file could not
be read or an entry was not extracted.
";

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => cli::fail(TOOL, &message),
    }
}

fn number(args: &cli::Args, name: &str, default: u64) -> Result<u64, String> {
    args.value(name).map_or(Ok(default), |v| {
        v.parse()
            .map_err(|_| format!("{name} needs a number, not {v}"))
    })
}

fn run() -> Result<ExitCode, String> {
    let args = cli::Args::parse(
        std::env::args().skip(1),
        &[
            "--findings",
            "--verify",
            "--json",
            "--help",
            "--version",
            "-h",
            "-V",
        ],
        &[
            "--extract",
            "--fail-on",
            "--per-kind",
            "--max-output",
            "--max-size",
        ],
    )?;
    let print = |s: &str| cli::print(s).map_err(|e| e.to_string());
    if args.has("--help") || args.has("-h") {
        print(HELP)?;
        return Ok(ExitCode::SUCCESS);
    }
    if args.has("--version") || args.has("-V") {
        print(&format!("{TOOL} {}\n", env!("CARGO_PKG_VERSION")))?;
        return Ok(ExitCode::SUCCESS);
    }
    let [file] = args.positional.as_slice() else {
        return Err("give one file, or --help".into());
    };
    let json = args.has("--json");
    let fail_on = match args.value("--fail-on") {
        None => None,
        Some(level) => Some(
            Severity::ALL
                .into_iter()
                .find(|s| s.label() == level)
                .ok_or(format!(
                    "--fail-on needs info, low, medium or high, not {level}"
                ))?,
        ),
    };
    let per_kind = number(&args, "--per-kind", if json { 100 } else { 5 })?;
    let options = Options {
        verify: args.has("--verify"),
        max_output: number(&args, "--max-output", 1 << 30)?,
        per_kind: usize::try_from(per_kind).unwrap_or(usize::MAX),
    };
    let data = cli::read_file(file, number(&args, "--max-size", 1 << 32)?)?;
    let zip = Archive::parse(&data).map_err(|e| format!("{file}: {e}"))?;
    let report = zip.findings(&options);

    let mut code = ExitCode::SUCCESS;
    if fail_on.is_some_and(|level| report.worst() >= Some(level)) {
        code = ExitCode::from(1);
    }
    let mut outcomes = None;
    if let Some(dir) = args.value("--extract") {
        let done = extract::extract(&zip, Path::new(dir), options.max_output)
            .map_err(|e| format!("{dir}: {e}"))?;
        if done.iter().any(|o| matches!(o, Outcome::Skipped(_))) {
            code = ExitCode::from(2);
        }
        outcomes = Some(done);
    }
    let out = if json {
        let mut out = to_json(&zip, &report, outcomes.as_deref()).pretty();
        out.push('\n');
        out
    } else if let Some(outcomes) = &outcomes {
        extracted(&zip, outcomes)
    } else if args.has("--findings") || args.has("--verify") {
        findings(&zip, &report)
    } else {
        list(&zip, &report)
    };
    print(&out)?;
    Ok(code)
}

fn place(span: Span) -> String {
    format!("{:#x}+{}", span.offset, span.len)
}

fn method(entry: &Entry<'_>) -> String {
    method_name(entry.method).map_or_else(|| format!("method {}", entry.method), str::to_owned)
}

fn date(time: Option<DateTime>) -> Option<String> {
    time.map(|t| t.to_string())
}

fn list(zip: &Archive<'_>, report: &Report) -> String {
    let rows: Vec<Vec<String>> = zip
        .entries()
        .iter()
        .map(|e| {
            vec![
                place(e.central),
                e.local.as_ref().map_or("-".into(), |l| place(l.span)),
                e.data.map_or("-".into(), place),
                e.size.to_string(),
                method(e),
                format!("{:08x}", e.crc32),
                date(e.modified()).unwrap_or("-".into()),
                e.name.to_string(),
            ]
        })
        .collect();
    let header = [
        "RECORD", "HEADER", "DATA", "SIZE", "METHOD", "CRC", "MODIFIED", "NAME",
    ];
    let mut out = text::table(&header, &rows);
    let total = zip
        .entries()
        .iter()
        .fold(0u64, |n, e| n.saturating_add(e.size));
    let _ = writeln!(
        out,
        "\n{} entries, {total} bytes unpacked, {} bytes in the file",
        zip.entries().len(),
        zip.file().len()
    );
    push_warnings(&mut out, zip, report);
    let _ = writeln!(out, "{}", summary(report));
    if !report.findings.is_empty() {
        out.push_str("Use --findings to see them.\n");
    }
    out
}

fn summary(report: &Report) -> String {
    let counts: Vec<String> = Severity::ALL
        .iter()
        .rev()
        .map(|&s| (report.count(s), s.label()))
        .filter(|(n, _)| *n > 0)
        .map(|(n, label)| format!("{n} {label}"))
        .collect();
    if counts.is_empty() {
        "Findings: none".into()
    } else {
        format!("Findings: {}", counts.join(", "))
    }
}

fn push_warnings(out: &mut String, zip: &Archive<'_>, report: &Report) {
    for Warning { span, message } in zip.warnings().iter().chain(&report.warnings) {
        let _ = writeln!(out, "Warning: {} ({})", text::safe(message), place(*span));
    }
}

fn findings(zip: &Archive<'_>, report: &Report) -> String {
    let mut out = String::new();
    for f in &report.findings {
        let _ = writeln!(out, "{:<6}  {}", f.severity.label().to_uppercase(), f.id);
        let _ = writeln!(out, "        {}", text::safe(&f.message));
        for e in &f.spans {
            let _ = writeln!(out, "        {:<18} {}", place(e.span), e.label);
        }
        out.push('\n');
    }
    for (id, severity, n) in &report.omitted {
        let _ = writeln!(out, "{n} more {} {id}, see --per-kind", severity.label());
    }
    push_warnings(&mut out, zip, report);
    let _ = writeln!(out, "{}", summary(report));
    out
}

fn extracted(zip: &Archive<'_>, outcomes: &[Outcome]) -> String {
    let mut out = String::new();
    let (mut files, mut bytes, mut skipped) = (0, 0u64, 0);
    for (entry, outcome) in zip.entries().iter().zip(outcomes) {
        match outcome {
            Outcome::Written(_, size) => {
                files += 1;
                bytes += size;
            }
            Outcome::Directory(_) => {}
            Outcome::Skipped(reason) => {
                skipped += 1;
                let name = text::safe(&entry.name);
                let _ = writeln!(out, "skipped {name}: {}", text::safe(reason));
            }
        }
    }
    let _ = writeln!(
        out,
        "{files} files, {bytes} bytes written, {skipped} entries skipped"
    );
    out
}

fn span(s: Span) -> Json {
    Json::object()
        .with("offset", s.offset)
        .with("length", s.len)
}

fn hex(bytes: &[u8]) -> String {
    didik_core::hash::hex(bytes)
}

fn entry_json(e: &Entry<'_>) -> Json {
    let local = e.local.as_ref().map(|l| {
        Json::object()
            .with("span", span(l.span))
            .with("name_hex", hex(l.raw_name))
            .with("flags", l.flags)
            .with("method", l.method)
            .with("crc32", format!("{:08x}", l.crc32))
            .with("compressed_size", l.compressed_size)
            .with("size", l.size)
    });
    let extra: Json = e
        .extra()
        .map(|f| {
            Json::object()
                .with("id", f.id)
                .with("name", f.label())
                .with("span", span(f.span))
        })
        .collect();
    Json::object()
        .with("index", e.index)
        .with("name", &*e.name)
        .with("name_hex", hex(e.raw_name))
        .with("name_encoding", e.name_encoding.label())
        .with("flags", e.flags)
        .with("method", e.method)
        .with("method_name", method_name(e.method))
        .with("crc32", format!("{:08x}", e.crc32))
        .with("compressed_size", e.compressed_size)
        .with("size", e.size)
        .with("modified", date(e.modified()))
        .with("modified_utc", date(e.modified_utc()))
        .with("unix_mode", e.unix_mode().map(|m| format!("{m:o}")))
        .with("central", span(e.central))
        .with("local", local)
        .with("data", e.data.map(span))
        .with("descriptor", e.descriptor.map(|d| span(d.span)))
        .with("extra", extra)
        .with("comment", text::safe_bytes(e.comment))
}

fn to_json(zip: &Archive<'_>, report: &Report, outcomes: Option<&[Outcome]>) -> Json {
    let end = zip.end();
    let (entries, size, offset) = end.resolved();
    let archive = Json::object()
        .with("size", zip.file().len())
        .with("base", zip.base())
        .with("directory", span(zip.directory()))
        .with(
            "end_record",
            Json::object()
                .with("span", span(end.span))
                .with("zip64", end.zip64.map(|z| span(z.span)))
                .with("entries", entries)
                .with("directory_size", size)
                .with("directory_offset", offset)
                .with("comment", text::safe_bytes(end.comment)),
        )
        .with("signing_block", zip.signing_block().map(|b| span(b.span)));
    let findings: Json = report
        .findings
        .iter()
        .map(|f| {
            let spans: Json = f
                .spans
                .iter()
                .map(|e| span(e.span).with("label", e.label))
                .collect();
            Json::object()
                .with("id", f.id)
                .with("severity", f.severity.label())
                .with("entry", f.entry)
                .with("message", f.message.as_str())
                .with("spans", spans)
        })
        .collect();
    let omitted: Json = report
        .omitted
        .iter()
        .map(|(id, severity, n)| {
            Json::object()
                .with("id", *id)
                .with("severity", severity.label())
                .with("count", *n)
        })
        .collect();
    let warnings: Json = zip
        .warnings()
        .iter()
        .chain(&report.warnings)
        .map(|w| {
            Json::object()
                .with("message", w.message.as_str())
                .with("span", span(w.span))
        })
        .collect();
    let mut out = Json::object()
        .with("tool", TOOL)
        .with("version", env!("CARGO_PKG_VERSION"))
        .with("schema", 1)
        .with("archive", archive)
        .with(
            "entries",
            zip.entries().iter().map(entry_json).collect::<Json>(),
        )
        .with("findings", findings)
        .with("findings_omitted", omitted);
    if let Some(outcomes) = outcomes {
        let extracted: Json = outcomes
            .iter()
            .enumerate()
            .map(|(i, o)| {
                let (path, skipped) = match o {
                    Outcome::Written(p, _) | Outcome::Directory(p) => {
                        (Some(p.display().to_string()), None)
                    }
                    Outcome::Skipped(why) => (None, Some(why.as_str())),
                };
                Json::object()
                    .with("entry", i)
                    .with("path", path)
                    .with("skipped", skipped)
            })
            .collect();
        out = out.with("extracted", extracted);
    }
    out.with("warnings", warnings)
}
