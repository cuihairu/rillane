// RIL-037 helper verb surface (skeleton, code-first — see Package.swift
// header for the verification boundary).
//
// The verb set mirrors the OS-free plan faces of
// crates/rillane-platform/src/network/macos_takeover.rs: every privileged
// action the app side may request is one verb, each carrying an explicit
// undo story (the route steps are journaled by the Rust plane's
// CrashJournal contract; the helper never invents system changes the
// journal cannot replay).

import Foundation

/// One privileged verb the helper accepts over its boundary.
enum HelperVerb: String {
    /// Open a utun device and return its kernel-assigned interface name.
    /// Real body (device batch): IOKit kern control connect to
    /// UTUN_CONTROL (0xFFFFFF03) + connect index; the fd stays helper-owned.
    case prepareTunnel = "prepare-tunnel"

    /// Apply one macOS takeover plan step (route add / networksetup set).
    /// Real body (device batch): spawn the argv through the journaling
    /// executor shape — only successful in-family steps are journaled.
    case applyStep = "apply-step"

    /// Undo the most recent steps in reverse order (rollback face).
    case rollback = "rollback"

    /// Replay pending journal entries after a crash / network switch.
    case recover = "recover"

    /// Tear the tunnel down: split routes removed, DNS reset, utun closed.
    case teardown = "teardown"
}

/// Exit codes (documented contract — the app side maps these to user-facing
/// states; never reinterpret after the fact).
enum HelperExitCode: Int32 {
    /// Verb executed; result payload on stdout (JSONL line).
    case ok = 0
    /// Usage error: unknown verb or malformed arguments.
    case usage = 64
    /// The requested system change failed (route/networksetup nonzero).
    /// The journal retains nothing for a failed step (no system change).
    case stepFailed = 65
    /// Privilege missing (helper launched outside launchd/root context).
    /// Acceptance "权限失败不半接管": refuse before touching anything.
    case notPrivileged = 77
}
