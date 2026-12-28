use lingopack_core::coverage::{LanguageCompatibility, Maturity, TestResult};

fn native(
    id: &str,
    name: &str,
    extensions: &[&str],
    provider: &str,
    toolchains: &[&str],
    build_systems: &[&str],
) -> LanguageCompatibility {
    let mut record = LanguageCompatibility::new(id, name, extensions);
    record.detection = true;
    record.native_provider = Some(provider.into());
    record.generic_toolchain = true;
    record.build_systems = build_systems.iter().map(|s| s.to_string()).collect();
    record.toolchains = toolchains.iter().map(|s| s.to_string()).collect();
    record.runtime_packaging = true;
    record.cross_compilation = "toolchain-dependent; explicit target configuration required".into();
    record.maturity = Maturity::NativeProvider;
    record
}

fn generic(
    id: &str,
    name: &str,
    extensions: &[&str],
    toolchains: &[&str],
    notes: &str,
) -> LanguageCompatibility {
    let mut record = LanguageCompatibility::new(id, name, extensions);
    record.detection = false;
    record.native_provider = None;
    record.generic_toolchain = true;
    record.runtime_packaging = true;
    record.toolchains = toolchains.iter().map(|s| s.to_string()).collect();
    record.cross_compilation = "toolchain-dependent".into();
    record.maturity = Maturity::GenericBuildable;
    record.notes = Some(notes.into());
    record
}

/// The transparent compatibility catalog. Entries reach `IntegrationTested` or
/// higher only after an end-to-end fixture passes and `tests/verified.json` is
/// updated by the verification harness. Recognition alone grants only
/// `NativeProvider` (implementation present, compatibility test not yet run).
pub fn language_catalog() -> Vec<LanguageCompatibility> {
    vec![
        // Mandatory JavaScript ecosystem
        native("javascript", "JavaScript", &["js", "mjs", "cjs", "jsx"], "node", &["node"], &["npm", "pnpm", "yarn", "node scripts"]),
        native("typescript", "TypeScript", &["ts", "tsx", "mts", "cts"], "node", &["node", "tsc"], &["npm", "pnpm", "yarn", "tsc"]),
        native("nodejs", "Node.js", &["js", "mjs", "cjs"], "node", &["node", "npm", "pnpm", "yarn"], &["package.json scripts", "Make"]),
        native("bun", "Bun", &["ts", "tsx", "js", "jsx"], "bun", &["bun"], &["bun scripts"]),
        native("deno", "Deno", &["ts", "tsx", "js", "jsx"], "deno", &["deno"], &["deno tasks"]),
        // Mandatory backend/general-purpose
        native("python", "Python", &["py"], "python", &["python3", "uv", "poetry", "pipenv", "pip"], &["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"]),
        native("go", "Go", &["go"], "go", &["go"], &["go build", "go.mod"]),
        native("php", "PHP", &["php"], "php", &["php", "composer"], &["composer", "php -S"]),
        native("java", "Java", &["java"], "jvm", &["java", "javac", "jar", "mvn", "gradle"], &["javac", "Maven", "Gradle", "Ant"]),
        native("kotlin", "Kotlin", &["kt", "kts"], "jvm", &["kotlinc", "java", "Gradle"], &["kotlinc", "Gradle"]),
        native("scala", "Scala", &["scala"], "jvm", &["scalac", "scala", "sbt"], &["scalac", "sbt"]),
        native("ruby", "Ruby", &["rb", "rake"], "ruby", &["ruby", "bundle"], &["Bundler", "Rack", "Rails"]),
        native("csharp", "C#", &["cs"], "dotnet", &["dotnet"], &["MSBuild", "dotnet CLI"]),
        native("dotnet", ".NET", &["csproj", "fsproj", "vbproj", "sln"], "dotnet", &["dotnet"], &["MSBuild", "dotnet CLI"]),
        native("fsharp", "F#", &["fs", "fsproj"], "dotnet", &["dotnet"], &["MSBuild", "dotnet CLI"]),
        native("vbnet", "Visual Basic .NET", &["vb", "vbproj"], "dotnet", &["dotnet"], &["MSBuild", "dotnet CLI"]),
        native("rust", "Rust", &["rs"], "rust", &["cargo", "rustc"], &["Cargo"]),
        native("elixir", "Elixir", &["ex", "exs"], "elixir", &["elixir", "mix"], &["Mix", "Mix releases"]),
        native("gleam", "Gleam", &["gleam"], "gleam", &["gleam", "erlang", "rebar3"], &["Gleam build"]),
        native("clojure", "Clojure", &["clj", "cljs", "cljc", "edn"], "clojure", &["clojure", "lein"], &["Clojure CLI", "Leiningen"]),
        native("cobol", "COBOL", &["cob", "cbl", "cobol"], "cobol", &["cobc"], &["GnuCOBOL"]),
        native("crystal", "Crystal", &["cr"], "crystal", &["crystal", "shards"], &["Shards"]),
        native("dart", "Dart", &["dart"], "dart", &["dart", "flutter"], &["dart compile", "flutter build web"]),
        native("flutter", "Flutter", &["dart"], "dart", &["flutter", "dart"], &["flutter build web"]),
        native("haskell", "Haskell", &["hs", "lhs"], "haskell", &["ghc", "cabal", "stack"], &["Cabal", "Stack"]),
        native("swift", "Swift", &["swift"], "swift", &["swift", "swiftc"], &["SwiftPM", "swiftc"]),
        native("zig", "Zig", &["zig"], "zig", &["zig"], &["zig build"]),
        // Mandatory systems programming
        native("c", "C", &["c", "h"], "c", &["cc", "clang", "gcc"], &["Make", "CMake", "Meson", "Ninja", "Autotools", "direct cc"]),
        native("cpp", "C++", &["cpp", "cc", "cxx", "hpp", "hxx"], "c", &["c++", "clang++", "g++"], &["Make", "CMake", "Meson", "Ninja", "Autotools", "direct c++"]),
        native("assembly", "Assembly", &["s", "asm"], "c", &["cc", "nasm"], &["cc", "nasm", "Make", "CMake"]),
        native("objective-c", "Objective-C", &["m", "mm"], "c", &["clang", "cc"], &["clang", "Make", "CMake"]),
        // Mandatory functional and specialized
        native("scheme", "Scheme", &["scm", "ss", "sld"], "scheme", &["guile", "csi", "scheme"], &["Guile"]),
        native("racket", "Racket", &["rkt"], "racket", &["racket", "raco"], &["raco"]),
        native("lua", "Lua", &["lua"], "lua", &["lua", "luac"], &["luac"]),
        native("perl", "Perl", &["pl", "pm", "t"], "perl", &["perl"], &["perl -c"]),
        native("tcl", "Tcl", &["tcl"], "tcl", &["tclsh"], &["tclsh"]),
        native("groovy", "Groovy", &["groovy"], "jvm", &["groovy", "groovyc", "java"], &["groovyc"]),
        // Mandatory web and static
        native("html", "HTML", &["html", "htm"], "static", &[], &["static directory"]),
        native("staticfile", "Staticfile", &[], "static", &[], &["Staticfile"]),
        native("css", "CSS", &["css"], "static", &[], &["static directory"]),
        native("hugo", "Hugo", &["html", "md", "toml"], "static", &["hugo"], &["Hugo"]),
        native("jekyll", "Jekyll", &["md", "html", "rb"], "static", &["ruby", "bundle", "jekyll"], &["Jekyll"]),
        // Mandatory scripting
        native("shell", "Shell scripts", &["sh"], "shell", &["sh", "bash", "zsh", "fish"], &["shell syntax check"]),
        native("bash", "Bash", &["sh", "bash"], "shell", &["bash"], &["bash -n"]),
        native("zsh", "Zsh", &["zsh"], "shell", &["zsh"], &["zsh -n"]),
        native("fish", "Fish", &["fish"], "shell", &["fish"], &["fish -n"]),
        native("powershell", "PowerShell", &["ps1", "psm1", "psd1"], "powershell", &["pwsh"], &["PowerShell parser"]),
        // Additional specialized compilers with table-driven providers
        native("fortran", "Fortran", &["f", "f90", "f95", "f03", "f08", "for"], "fortran", &["gfortran"], &["gfortran", "CMake", "Make"]),
        native("pascal", "Pascal", &["pas", "pp"], "pascal", &["fpc"], &["Free Pascal"]),
        native("delphi", "Delphi", &["dpr", "pas"], "pascal", &["fpc"], &["Free Pascal"]),
        native("nim", "Nim", &["nim", "nims"], "nim", &["nim", "nimble"], &["nim c"]),
        native("dlang", "D", &["d", "di"], "dlang", &["ldc2", "dub"], &["ldc2", "dub"]),
        native("julia", "Julia", &["jl"], "julia", &["julia"], &["Pkg"]),
        native("r", "R", &["r", "R"], "r", &["Rscript"], &["Rscript"]),
        native("ocaml", "OCaml", &["ml", "mli"], "ocaml", &["ocamlopt"], &["ocamlopt", "dune"]),
        native("ada", "Ada", &["adb", "ads"], "ada", &["gnatmake"], &["GNAT"]),
        native("prolog", "Prolog", &["pro", "prolog"], "prolog", &["swipl"], &["SWI-Prolog"]),
        native("smalltalk", "Smalltalk", &["st"], "smalltalk", &["gst"], &["GNU Smalltalk"]),
        native("solidity", "Solidity", &["sol"], "solidity", &["solc"], &["solc"]),
        native("cuda", "CUDA", &["cu"], "cuda", &["nvcc"], &["nvcc"]),
        native("verilog", "Verilog", &["v"], "verilog", &["iverilog"], &["Icarus Verilog"]),
        native("systemverilog", "SystemVerilog", &["sv"], "verilog", &["iverilog"], &["Icarus Verilog"]),
        // Generic-only ecosystems: buildable via custom toolchain/build definitions; native providers are future work
        generic("vhdl", "VHDL", &["vhd", "vhdl"], &["ghdl"], "Use [build]/[toolchain] in lingopack.toml until a native table provider is verified."),
        generic("haxe", "Haxe", &["hx"], &["haxe"], "Build via lingopack.toml custom toolchain (for example haxe -main Main -cpp out)."),
        generic("gdscript", "GDScript", &["gd"], &["godot"], "Godot export presets are project-specific; declare the export command in lingopack.toml."),
        generic("elm", "Elm", &["elm"], &["elm"], "Declare elm make in lingopack.toml; static output exports as a directory."),
        generic("purescript", "PureScript", &["purs"], &["purs", "spago"], "Declare spago build in lingopack.toml."),
        generic("rescript", "ReScript", &["res"], &["rescript"], "Declare rescript build in lingopack.toml."),
        generic("reasonml", "ReasonML", &["re", "rei"], &["dune", "bsb"], "Declare the build command in lingopack.toml."),
        generic("idris", "Idris", &["idr"], &["idris2"], "Declare idris2 --build in lingopack.toml."),
        generic("lean", "Lean", &["lean"], &["lake"], "Declare lake build in lingopack.toml."),
        generic("agda", "Agda", &["agda", "lagda"], &["agda"], "Declare agda in lingopack.toml."),
        generic("common-lisp", "Common Lisp", &["lisp", "lsp", "asd"], &["sbcl"], "Declare an SBCL build command in lingopack.toml."),
        generic("move", "Move", &["move"], &["move"], "Declare move build in lingopack.toml."),
        generic("cairo", "Cairo", &["cairo"], &["scarb"], "Declare scarb build in lingopack.toml."),
        generic("vyper", "Vyper", &["vy"], &["vyper"], "Declare the vyper output command in lingopack.toml."),
        generic("opencl", "OpenCL", &["cl"], &["clang"], "Declare clang -x cl build flags in lingopack.toml."),
        generic("wasm", "WebAssembly", &["wasm", "wat"], &["wasmtime", "wat2wasm"], "Declare the Wasm build/runtime command in lingopack.toml."),
        generic("wasi", "WASI", &["wasm"], &["wasmtime"], "Declare the WASI runtime command in lingopack.toml."),
        generic("lunatic", "Lunatic", &["lunatic"], &["lunatic"], "Declare the Lunatic build/run command in lingopack.toml."),
        generic("zig-cc", "Zig CC (C/C++ alternative toolchain)", &["c", "cpp"], &["zig"], "Use [toolchain] to select zig cc for C/C++ projects."),
    ]
}

/// Apply locally verified compatibility results from the checked-in evidence
/// file. Only tests that actually executed may update a record.
pub fn verified_catalog() -> Vec<LanguageCompatibility> {
    let records = language_catalog();
    let Some(path) = std::env::var_os("LINGOPACK_VERIFIED_CATALOG").map(std::path::PathBuf::from)
    else {
        // In-tree evidence is compiled into the binary when present; runtime
        // override lets the test harness show fresh results before a rebuild.
        return apply_embedded_evidence(records);
    };
    if let Ok(text) = std::fs::read_to_string(path) {
        apply_evidence_json(records, &text)
    } else {
        records
    }
}

fn apply_embedded_evidence(records: Vec<LanguageCompatibility>) -> Vec<LanguageCompatibility> {
    match option_env!("LINGOPACK_VERIFIED_EVIDENCE") {
        Some(text) => apply_evidence_json(records, text),
        None => records,
    }
}

fn apply_evidence_json(
    mut records: Vec<LanguageCompatibility>,
    text: &str,
) -> Vec<LanguageCompatibility> {
    let Ok(evidence) = serde_json::from_str::<serde_json::Value>(text) else {
        return records;
    };
    let Some(map) = evidence.as_object() else {
        return records;
    };
    for record in &mut records {
        let Some(entry) = map.get(&record.id) else {
            continue;
        };
        if let Some(platforms) = entry.get("tested_platforms").and_then(|v| v.as_array()) {
            record.tested_platforms = platforms
                .iter()
                .filter_map(|p| p.as_str().map(str::to_string))
                .collect();
        }
        if let Some(date) = entry.get("last_verified").and_then(|v| v.as_str()) {
            record.last_verified = Some(date.to_string());
        }
        if let Some(result) = entry.get("test_result").and_then(|v| v.as_str()) {
            record.test_result = match result {
                "passed" => TestResult::Passed,
                "failed" => TestResult::Failed,
                "skipped" => TestResult::Skipped,
                _ => TestResult::NotRun,
            };
        }
        if let Some(maturity) = entry.get("maturity").and_then(|v| v.as_str()) {
            record.maturity = match maturity {
                "detected" => Maturity::Detected,
                "generic-buildable" => Maturity::GenericBuildable,
                "native-provider" => Maturity::NativeProvider,
                "integration-tested" => Maturity::IntegrationTested,
                "reproducible" => Maturity::Reproducible,
                "production-validated" => Maturity::ProductionValidated,
                _ => record.maturity,
            };
        }
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn mandatory_languages_have_distinct_records_and_providers() {
        let catalog = language_catalog();
        let ids: BTreeSet<&str> = catalog.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), catalog.len());
        for mandatory in [
            "javascript",
            "typescript",
            "bun",
            "deno",
            "python",
            "go",
            "php",
            "java",
            "ruby",
            "csharp",
            "dotnet",
            "rust",
            "elixir",
            "gleam",
            "clojure",
            "cobol",
            "crystal",
            "dart",
            "fsharp",
            "haskell",
            "scala",
            "swift",
            "zig",
            "c",
            "cpp",
            "assembly",
            "scheme",
            "lua",
            "perl",
            "tcl",
            "groovy",
            "html",
            "staticfile",
            "css",
            "shell",
            "bash",
            "zsh",
            "powershell",
        ] {
            let record = catalog
                .iter()
                .find(|r| r.id == mandatory)
                .unwrap_or_else(|| panic!("missing {mandatory}"));
            assert!(record.detection, "{mandatory} must be detectable");
            assert!(
                record.native_provider.is_some(),
                "{mandatory} must have a native provider"
            );
        }
    }

    #[test]
    fn evidence_overlay_only_changes_addressed_fields() {
        let records = language_catalog();
        let updated = apply_evidence_json(
            records,
            r#"{"rust":{"tested_platforms":["macos-arm64"],"last_verified":"2026-12-28","test_result":"passed","maturity":"integration-tested"}}"#,
        );
        let rust = updated.iter().find(|r| r.id == "rust").unwrap();
        assert_eq!(rust.test_result, TestResult::Passed);
        assert_eq!(rust.maturity, Maturity::IntegrationTested);
        assert_eq!(rust.tested_platforms, vec!["macos-arm64"]);
    }
}
