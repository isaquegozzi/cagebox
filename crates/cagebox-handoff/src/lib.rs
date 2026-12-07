//! Trust-Handoff Quarantine Gate (M2): deterministic deferred-execution classifier,
//! strict semantic Git/JSON/TOML parsers, safe `lstat`/`O_NOFOLLOW` walker, zero-TOCTOU
//! `BLAKE3` quarantine store, 3-way host-drift sync engine, and colored diff renderer.

pub mod classifier;
pub mod diff;
pub mod error;
pub mod parsers;
pub mod quarantine;
pub mod walk;

pub use classifier::{
    Classification, MutationContext, MutationKind, Severity, VectorKind, classify_mutation,
    detect_executable_magic, is_ephemeral_dir_path, is_protected_host_secret,
    normalize_path_for_matching,
};
pub use diff::{render_quarantine_diff, sanitize_terminal_text};
pub use error::{EXIT_CODE_QUARANTINE_PENDING, HandoffError};
pub use parsers::{
    GitConfigAnalysis, GitConfigFinding, ManifestDiffVerdict, StrictJsonValue,
    analyze_cargo_toml_change, analyze_package_json_change, inspect_git_config, parse_strict_json,
};
pub use quarantine::{
    LiveQuarantineReport, ProjectLock, QuarantineHoldRequest, QuarantineItem, QuarantineStatus,
    QuarantineStore, RejectedFile, SyncReport, atomic_write_file, atomic_write_file_checked,
    compute_quarantine_hash, evaluate_and_sync, evaluate_and_sync_with_held_lock,
    evaluate_live_and_quarantine, verify_no_symlinks_in_destination,
};
pub use walk::{
    EntryKind, MAX_WALK_DEPTH, SafeFileRead, WalkEntry, WalkOptions, WalkOutput, WalkRejection,
    WorkspaceManifest, capture_manifest, check_symlink_escapes_in_root,
    check_symlink_escapes_with_roots, normalize_unicode_lower, safe_read_regular_file,
    strip_special_mode_bits, symlink_target_escapes_lexically, validate_rel_path, walk_workspace,
};
