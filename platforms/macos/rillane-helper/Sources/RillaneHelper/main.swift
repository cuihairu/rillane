// RIL-037 helper entry point (skeleton, code-first).
//
// Honest stub: verbs parse, the privilege gate is real (exit 77 before any
// system change), and every real IO body is a named device-batch gap —
// never-run privileged IO is not delivered. Run it on a Mac today and it
// exits 77 unprivileged / 65 on any apply attempt (documented), which is
// exactly the observable contract the device batch builds against.

import Foundation

let verbs: Set<String> = [
    HelperVerb.prepareTunnel.rawValue,
    HelperVerb.applyStep.rawValue,
    HelperVerb.rollback.rawValue,
    HelperVerb.recover.rawValue,
    HelperVerb.teardown.rawValue,
]

let args = CommandLine.arguments
guard args.count >= 2, verbs.contains(args[1]) else {
    FileHandle.standardError.write(
        Data("usage: RillaneHelper <prepare-tunnel|apply-step|rollback|recover|teardown> [...]\n".utf8)
    )
    exit(HelperExitCode.usage.rawValue)
}

let verb = args[1]

// Privilege gate FIRST: accept nothing, touch nothing, half-takeover nothing
// unless running as root inside the launchd context.
if geteuid() != 0 {
    FileHandle.standardError.write(
        Data("RillaneHelper: not running privileged (expected via launchd/SMAppService); refusing '\(verb)'\n".utf8)
    )
    exit(HelperExitCode.notPrivileged.rawValue)
}

switch verb {
case HelperVerb.prepareTunnel.rawValue:
    // Device batch: IOKit kern control utun open; emit {"iface": "utunN"}.
    FileHandle.standardError.write(Data("prepare-tunnel: not implemented (device batch)\n".utf8))
    exit(HelperExitCode.stepFailed.rawValue)
case HelperVerb.applyStep.rawValue:
    // Device batch: spawn argv[2...] through the journaling executor shape.
    FileHandle.standardError.write(Data("apply-step: not implemented (device batch)\n".utf8))
    exit(HelperExitCode.stepFailed.rawValue)
case HelperVerb.rollback.rawValue, HelperVerb.recover.rawValue, HelperVerb.teardown.rawValue:
    // Device batch: reverse-order undo / journal replay / full teardown.
    FileHandle.standardError.write(Data("\(verb): not implemented (device batch)\n".utf8))
    exit(HelperExitCode.stepFailed.rawValue)
default:
    // Unreachable: the verbs set gate above already rejected unknown verbs.
    exit(HelperExitCode.usage.rawValue)
}
