import Foundation
import Darwin
import CryptoKit

public enum ClashBootstrapError: Error, LocalizedError {
    case unsupportedScript, invalidRegistry, unsafeFile, usbNotIdentified
    case recovery(String)
    public var errorDescription: String? {
        switch self {
        case .recovery(let detail): detail
        case .unsupportedScript: "Clash 存在自定义扩展脚本，已保留原文件；自动订阅接入需要先检查该脚本。"
        case .invalidRegistry: "Clash 订阅关联无法读取，未安装全局路由保护。"
        case .unsafeFile: "Clash 扩展文件路径或权限异常，未安装全局路由保护。"
        case .usbNotIdentified: "尚未确认指定设备的 USB 网络接口。请连接 iPhone 或随身 Wi-Fi，开启 USB 供网并选择 USB 出口，再接入自动路由。"
        }
    }
}

public enum ClashBootstrap {
    public static let identityScript = "function main(config, profileName) { return config; }\n"
    private static let global = "Script"
    private static let managed = "global-managed.js"
    private static let journal = "scripts.json"

    private struct Registry {
        let selected: String
        let files: [String: String]

        init(_ data: Data) throws {
            guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let items = root["items"] as? [[String: Any]],
                  let current = root["current"] as? String,
                  let profile = items.first(where: { $0["uid"] as? String == current }) else {
                throw ClashBootstrapError.invalidRegistry
            }
            selected = (profile["option"] as? [String: Any])?["script"] as? String ?? global
            var paths = [String: String]()
            var names = Set<String>()
            for item in items where item["type"] as? String == "script" {
                guard let id = item["uid"] as? String, validID(id),
                      let file = item["file"] as? String, validFile(file),
                      paths.updateValue(file, forKey: id) == nil,
                      names.insert(file.lowercased()).inserted else {
                    throw ClashBootstrapError.invalidRegistry
                }
            }
            guard paths[global] == "Script.js", paths[selected] != nil else {
                throw ClashBootstrapError.invalidRegistry
            }
            files = paths
        }
    }

    private static func validID(_ id: String) -> Bool {
        id.range(of: #"\A[A-Za-z0-9_-]+\z"#, options: .regularExpression) != nil
    }

    private static func validFile(_ name: String) -> Bool {
        name.hasSuffix(".js") && !name.hasPrefix(".") && !name.contains("/") && !name.utf8.contains(0)
    }

    private static func digest(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    // Persist both sides before replacing a live file. After interruption its
    // bytes identify which step completed, even across a change of subscription.
    private struct Record: Codable {
        let file: String
        let original: Data
        let installed: Data
        var previous: Data?
        var previousBackup: Data?
        var verified = false
    }

    private static func backupName(_ id: String) -> String {
        id == global ? "global-original.js" : "legacy-\(id).js"
    }

    private static func entries(_ directory: URL) throws -> [String] {
        try rejectSymlink(directory, allowMissing: true)
        guard FileManager.default.fileExists(atPath: directory.path) else { return [] }
        return try FileManager.default.contentsOfDirectory(atPath: directory.path)
    }

    public static func requireEmptyBackupDirectory(_ backupDirectory: URL) throws {
        let names = try entries(backupDirectory)
        if names.isEmpty { return }
        guard names == [journal],
              try loadJournal(backupDirectory).values.allSatisfy({ $0.verified }) else {
            throw ProfileSyncError.detachedBackup
        }
    }

    private static func loadJournal(_ backup: URL) throws -> [String: Record] {
        guard let data = try optionalRead(backup.appendingPathComponent(journal)) else { return [:] }
        return try JSONDecoder().decode([String: Record].self, from: data)
    }

    private static func save(_ records: [String: Record], in backup: URL) throws {
        let url = backup.appendingPathComponent(journal)
        if records.isEmpty {
            if try optionalRead(url) != nil { try FileManager.default.removeItem(at: url) }
        } else {
            let encoder = JSONEncoder()
            encoder.outputFormatting = .sortedKeys
            let data = try encoder.encode(records)
            if try optionalRead(url) != data { try replace(data, at: url) }
        }
    }

    private static func records(in backup: URL, registry: Registry) throws -> [String: Record] {
        let names = try entries(backup)
        var result = try loadJournal(backup)
        result = result.filter { id, record in
            !record.verified || registry.files[id] != nil || names.contains(backupName(id))
        }
        // Earlier versions keyed backups by script UID. Leave unregistered
        // backups untouched because their destination cannot be established.
        for (id, file) in registry.files where result[id] == nil && names.contains(backupName(id)) {
            guard id == global || file == id + ".js" else {
                throw ClashBootstrapError.recovery("旧备份 \(backupName(id)) 缺少目标记录，且文件名与订阅脚本标识不符。请先核对并另存备份。")
            }
            let original = try read(backup.appendingPathComponent(backupName(id)))
            let installed = id == global
                ? try optionalRead(backup.appendingPathComponent(managed)) ?? original
                : Data(identityScript.utf8)
            result[id] = Record(file: file, original: digest(original), installed: digest(installed))
        }
        var targets = Set<String>()
        var backupNames = Set<String>()
        for (id, record) in result {
            guard validID(id), validFile(record.file),
                  backupNames.insert(backupName(id).lowercased()).inserted,
                  targets.insert(record.file.lowercased()).inserted,
                  registry.files[id] == nil || registry.files[id] == record.file,
                  !registry.files.contains(where: { $0.key != id && $0.value.lowercased() == record.file.lowercased() }) else {
                throw ClashBootstrapError.recovery("脚本目标已变化。请检查 ClashBridge 中的备份和订阅关联。")
            }
        }
        if let globalRecord = result[global],
           let saved = try optionalRead(backup.appendingPathComponent(managed)) {
            let hash = digest(saved)
            guard hash == globalRecord.installed || hash == globalRecord.previousBackup else {
                throw ClashBootstrapError.recovery("global-managed.js 已被修改。请先核对 ClashBridge 中的脚本备份。")
            }
        }
        return result
    }

    private static func missing(_ id: String) -> ClashBootstrapError {
        .recovery("缺少或无法核对原件 \(backupName(id))。请在 ClashBridge 中补回原件，再重试。其他可核对的脚本可单独恢复。")
    }

    private static func validate(_ record: Record, id: String, live: Data, backup: URL) throws {
        let hash = digest(live)
        guard hash == record.original || hash == record.installed || hash == record.previous else {
            throw ClashBootstrapError.recovery("脚本 \(record.file) 已被修改。请核对当前文件和 ClashBridge 中的 \(backupName(id))，再重试。")
        }
        let original = try optionalRead(backup.appendingPathComponent(backupName(id)))
        guard original.map(digest) == record.original ||
                (original == nil && hash == record.original) else { throw missing(id) }
    }

    public static func install(directory: URL, registry: Data, backupDirectory: URL,
                               script: String, ownedLegacy: String) throws -> Bool {
        let index = try Registry(registry)
        let profiles = directory.appendingPathComponent("profiles")
        try rejectSymlink(profiles)
        var state = try records(in: backupDirectory, registry: index)
        var changes = [(id: String, url: URL, before: Data, after: Data)]()
        for id in Set([global, index.selected]).sorted() {
            guard let file = index.files[id] else { throw ClashBootstrapError.invalidRegistry }
            let url = profiles.appendingPathComponent(file)
            let live = try read(url)
            if let record = state[id] {
                try validate(record, id: id, live: live, backup: backupDirectory)
            } else {
                if id == global, try optionalRead(backupDirectory.appendingPathComponent(managed)) != nil {
                    throw missing(id)
                }
                if identity(String(decoding: live, as: UTF8.self)) {
                    if id != global { continue }
                } else if id == global || live != Data(ownedLegacy.utf8) {
                    throw ClashBootstrapError.unsupportedScript
                }
            }
            let payload = Data((id == global ? script : identityScript).utf8)
            let original = state[id]?.original ?? digest(live)
            let previous = live == payload || digest(live) == original ? nil : digest(live)
            state[id] = Record(file: file, original: original, installed: digest(payload), previous: previous)
            changes.append((id, url, live, payload))
        }
        try FileManager.default.createDirectory(at: backupDirectory, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: backupDirectory.path)
        let saved = backupDirectory.appendingPathComponent(managed)
        let oldSaved = try optionalRead(saved)
        if oldSaved != Data(script.utf8) { state[global]?.previousBackup = oldSaved.map(digest) }
        try save(state, in: backupDirectory)
        for change in changes {
            let url = backupDirectory.appendingPathComponent(backupName(change.id))
            if try optionalRead(url) == nil {
                guard digest(change.before) == state[change.id]?.original else { throw missing(change.id) }
                try replace(change.before, at: url)
            }
        }
        if oldSaved != Data(script.utf8) { try replace(Data(script.utf8), at: saved) }
        var changed = false
        for change in changes where change.before != change.after {
            try replace(change.after, at: change.url, expecting: change.before)
            changed = true
        }
        for change in changes { state[change.id]?.previous = nil }
        state[global]?.previousBackup = nil
        try save(state, in: backupDirectory)
        try verifyInstalled(directory: directory, registry: registry, backupDirectory: backupDirectory, script: script)
        return changed
    }

    public static func verifyInstalled(directory: URL, registry: Data, backupDirectory: URL, script: String) throws {
        let index = try Registry(registry)
        let profiles = directory.appendingPathComponent("profiles")
        try rejectSymlink(profiles)
        let state = try records(in: backupDirectory, registry: index)
        for id in Set([global, index.selected]) {
            guard let file = index.files[id] else { throw ClashBootstrapError.invalidRegistry }
            let live = try read(profiles.appendingPathComponent(file))
            if let record = state[id] {
                try validate(record, id: id, live: live, backup: backupDirectory)
                guard digest(live) == record.installed else { throw ClashBootstrapError.unsupportedScript }
            } else if id == global { throw missing(id) }
            guard id == global ? live == Data(script.utf8) : identity(String(decoding: live, as: UTF8.self)) else {
                throw ClashBootstrapError.unsupportedScript
            }
        }
    }

    /// A false return means every known target was already restored.
    public static func restore(directory: URL, registry: Data, backupDirectory: URL) throws -> Bool {
        try recover(directory: directory, registry: registry, backup: backupDirectory, finish: false)
    }

    /// Call only after verifying the generated configuration and running core.
    public static func finishRestore(directory: URL, registry: Data, backupDirectory: URL) throws {
        _ = try recover(directory: directory, registry: registry, backup: backupDirectory, finish: true)
    }

    private static func recover(directory: URL, registry: Data, backup: URL, finish: Bool) throws -> Bool {
        let index = try Registry(registry)
        let profiles = directory.appendingPathComponent("profiles")
        try rejectSymlink(profiles)
        var state = try records(in: backup, registry: index)
        if !state.isEmpty { try save(state, in: backup) }
        var changed = false
        var failure: Error?
        for id in Set(state.keys).union([global, index.selected]).sorted() {
            do {
                guard let file = state[id]?.file ?? index.files[id] else { throw ClashBootstrapError.invalidRegistry }
                let url = profiles.appendingPathComponent(file)
                let live = try read(url)
                guard let record = state[id] else {
                    guard identity(String(decoding: live, as: UTF8.self)) else { throw missing(id) }
                    if id == global, try optionalRead(backup.appendingPathComponent(managed)) != nil {
                        throw missing(id)
                    }
                    continue
                }
                try validate(record, id: id, live: live, backup: backup)
                if digest(live) != record.original {
                    guard !finish else { throw ClashBootstrapError.unsupportedScript }
                    let original = try read(backup.appendingPathComponent(backupName(id)))
                    guard digest(original) == record.original else {
                        throw ClashBootstrapError.unsupportedScript
                    }
                    try replace(original, at: url, expecting: live)
                    changed = true
                }
                guard digest(try read(url)) == record.original else { throw ClashBootstrapError.unsupportedScript }
            } catch {
                if failure == nil { failure = error }
            }
        }
        if let failure { throw failure }
        if finish && !state.isEmpty {
            // A crash during deletion can leave only the journal. Verified
            // entries permit missing backups only while live bytes still match.
            for id in Array(state.keys) { state[id]?.verified = true }
            try save(state, in: backup)
            for name in state.keys.map(backupName) + [managed] {
                let url = backup.appendingPathComponent(name)
                if try optionalRead(url) != nil { try FileManager.default.removeItem(at: url) }
            }
            // A restored legacy script need not be a pass-through. Retain only
            // its digest so a second clean exit can still recognize it.
            state.removeValue(forKey: global)
            try save(state, in: backup)
        }
        return changed
    }

    private static func identity(_ script: String) -> Bool {
        let commentsRemoved = script.replacingOccurrences(of: "(?m)//[^\\n]*", with: "", options: .regularExpression)
        return commentsRemoved.range(of: "^\\s*function\\s+main\\s*\\(\\s*config\\s*(?:,\\s*profileName\\s*)?\\)\\s*\\{\\s*return\\s+config\\s*;?\\s*\\}\\s*$", options: .regularExpression) != nil
    }
    private static func rejectSymlink(_ url: URL, allowMissing: Bool = false) throws {
        do {
            let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
            guard attrs[.type] as? FileAttributeType != .typeSymbolicLink else { throw ClashBootstrapError.unsafeFile }
        } catch let error as NSError where allowMissing && error.domain == NSCocoaErrorDomain && error.code == NSFileReadNoSuchFileError { return }
    }
    private static func optionalRead(_ url: URL) throws -> Data? {
        try rejectSymlink(url, allowMissing: true)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try read(url)
    }
    private static func read(_ url: URL) throws -> Data {
        try rejectSymlink(url)
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard attrs[.type] as? FileAttributeType == .typeRegular,
              (attrs[.size] as? NSNumber)?.intValue ?? Int.max < 1_048_576 else { throw ClashBootstrapError.unsafeFile }
        return try Data(contentsOf: url)
    }
    private static func replace(_ data: Data, at url: URL, expecting previous: Data? = nil) throws {
        try rejectSymlink(url, allowMissing: true)
        let temporary = url.deletingLastPathComponent().appendingPathComponent(".ez-" + UUID().uuidString)
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw ClashBootstrapError.unsafeFile }
        defer { try? FileManager.default.removeItem(at: temporary) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        do { try handle.write(contentsOf: data); try handle.close() }
        catch { try? handle.close(); throw error }
        if let previous, try read(url) != previous { throw ClashBootstrapError.unsupportedScript }
        guard rename(temporary.path, url.path) == 0 else { throw ClashBootstrapError.unsafeFile }
    }
}
