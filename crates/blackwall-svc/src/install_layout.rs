//! The installed layout and its ACL, and the tests that keep `installer/BlackWall.wxs` honest.
//!
//! Windows draws the privilege boundary of this product with a folder. `%ProgramData%\BlackWall`
//! holds the decisions that make protection what it is — the allowlist (which programs may
//! never be frozen), the rule bundles, the threat-intelligence database, the quarantine with
//! its memory dumps — so it must be writable by `SYSTEM` and `Administrators` **only**. The
//! tray, an ordinary unelevated process in the user's session, still has to *read* two things
//! there (`incident.json` and `key_candidates.json`, for the recovery wizard) and therefore
//! gets read access and nothing else.
//!
//! That contract has two halves that live in different languages:
//!
//! * the WiX source declares the ACL (`util:PermissionEx` on each data folder), and
//! * `crates/blackwall-tray/src/paths.rs` keeps every path the tray *creates* under
//!   `%LOCALAPPDATA%`.
//!
//! Neither half can be exercised by `cargo test` on a machine without Windows, and the half
//! that matters most — "can a standard user tamper with the allowlist?" — fails silently: the
//! install succeeds, the service starts, and protection is quietly editable by the user. So the
//! source of the installer is read here as text and asserted against [`DATA_ACL`], which is the
//! same statement written down twice on purpose. The Windows smoke test additionally reads the
//! `MsiLockPermissionsEx` table out of the built MSI (`scripts/ci-smoke-windows.ps1`), so the
//! compiled package is checked as well as its source.
//!
//! Real application of the ACL to a folder (and the `ACCESS_DENIED` a standard user should meet
//! when trying to write there) needs a real machine: `[PENDING_WINDOWS_HOST_VERIFY]`, with the
//! one-line check in `docs/PROGRESS.md`.

/// Folder the MSI creates under `%ProgramData%` (and the tray's sibling under `%LOCALAPPDATA%`).
pub const DATA_DIR_NAME: &str = "BlackWall";

/// Every data folder the package owns, by WiX component id.
///
/// The root holds `allowlist.json`, `config.json` and `intel.db`; the five sub-folders hold the
/// quarantine, the intelligence store, the protected originals, the update staging area and the
/// active rule bundles. The order is the order they appear in the installer, which the test
/// relies on to report a missing folder by name.
pub const DATA_FOLDER_COMPONENTS: [(&str, &str); 6] = [
    ("DataRootComponent", "ProgramDataBlackWall"),
    ("QuarantineComponent", "QuarantineFolder"),
    ("IntelComponent", "IntelFolder"),
    ("ProtectedComponent", "ProtectedFolder"),
    ("StagingComponent", "StagingFolder"),
    ("RulesComponent", "RulesFolder"),
];

/// One account's rights on the data folders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclGrant {
    /// Account name as written in the WiX source.
    pub account: &'static str,
    /// `true` = full control, `false` = read + execute only.
    pub full: bool,
}

/// The ACL every data folder must carry: two owners, one reader.
pub const DATA_ACL: [AclGrant; 3] = [
    AclGrant {
        account: "SYSTEM",
        full: true,
    },
    AclGrant {
        account: "Administrators",
        full: true,
    },
    AclGrant {
        account: "Users",
        full: false,
    },
];

/// Attribute names that would grant a standard user the ability to change what protection does.
///
/// `Append` is in the list because it allows writing *inside* an existing file (the allowlist is
/// a file), and `TakeOwnership` because taking ownership is how a write-protected file becomes
/// writable. `Traverse`/`Read*`/`Synchronize`/`Execute` are absent: those are the rights the
/// reader is supposed to have.
pub const WRITE_RIGHTS: [&str; 11] = [
    "Append",
    "ChangePermission",
    "CreateChild",
    "CreateFile",
    "CreateLink",
    "CreateSubkeys",
    "Delete",
    "DeleteChild",
    "GenericAll",
    "GenericWrite",
    "TakeOwnership",
];

/// Right names the reader (`Users`) must have to open the quarantine's JSON artifacts.
pub const READ_RIGHTS: [&str; 2] = ["Read", "Traverse"];

/// WiX component that owns the Start-menu entry (hardening wave 14).
pub const START_MENU_COMPONENT: &str = "StartMenuShortcut";
/// Directory the entry lives in (`ProgramMenuFolder` → `BlackWall`).
pub const START_MENU_DIRECTORY: &str = "ProgramMenuBlackWall";
/// What the entry must point at: the tray, never the service.
pub const START_MENU_TARGET: &str = "[INSTALLFOLDER]blackwall-tray.exe";

#[cfg(test)]
mod tests {
    use super::*;

    /// The WiX source, with the comment blocks removed.
    ///
    /// Comments are stripped first and for the same reason the smoke test strips them: this
    /// file documents the rules it follows, so a comment that mentions `Users` or
    /// `util:PermissionEx` would otherwise be read as an authored element.
    fn wxs_code() -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("installer")
            .join("BlackWall.wxs");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
        strip_xml_comments(&text)
    }

    fn strip_xml_comments(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find("<!--") {
            out.push_str(&rest[..start]);
            match rest[start + 4..].find("-->") {
                Some(end) => rest = &rest[start + 4 + end + 3..],
                None => return out, // unterminated comment: nothing after it is code either
            }
        }
        out.push_str(rest);
        out
    }

    /// The `<Component …>…</Component>` block whose `Id` is `id`.
    fn component<'a>(code: &'a str, id: &str) -> &'a str {
        let marker = format!("Id=\"{id}\"");
        let start = code
            .find(&marker)
            .unwrap_or_else(|| panic!("the installer no longer declares {id}"));
        let end = code[start..]
            .find("</Component>")
            .unwrap_or_else(|| panic!("{id} has no closing tag"));
        &code[start..start + end]
    }

    /// `(attribute, value)` pairs of every `util:PermissionEx` element in `block`.
    fn permission_entries(block: &str) -> Vec<Vec<(String, String)>> {
        let mut entries = Vec::new();
        let mut rest = block;
        while let Some(start) = rest.find("<util:PermissionEx") {
            let end = rest[start..]
                .find("/>")
                .unwrap_or_else(|| panic!("unterminated PermissionEx: {rest}"));
            let tag = &rest[start + "<util:PermissionEx".len()..start + end];
            let mut attributes = Vec::new();
            let mut cursor = 0usize;
            while let Some(equals) = tag[cursor..].find('=') {
                let equals = cursor + equals;
                let name_start = tag[..equals]
                    .rfind(char::is_whitespace)
                    .map(|index| index + 1)
                    .unwrap_or(0);
                let name = tag[name_start..equals].trim().to_string();
                let value_start = tag[equals..]
                    .find('"')
                    .map(|index| equals + index + 1)
                    .unwrap_or(equals);
                let value_end = tag[value_start..]
                    .find('"')
                    .map(|index| value_start + index)
                    .unwrap_or(tag.len());
                attributes.push((name, tag[value_start..value_end].to_string()));
                cursor = value_end + 1;
            }
            entries.push(attributes);
            rest = &rest[start + end + 2..];
        }
        entries
    }

    fn attribute<'a>(entry: &'a [(String, String)], name: &str) -> Option<&'a str> {
        entry
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn every_data_folder_carries_the_documented_acl() {
        let code = wxs_code();
        for (component_id, _) in DATA_FOLDER_COMPONENTS {
            let block = component(&code, component_id);
            assert!(
                block.contains("<CreateFolder"),
                "{component_id} no longer creates its folder"
            );
            let entries = permission_entries(block);
            assert_eq!(
                entries.len(),
                DATA_ACL.len(),
                "{component_id} carries {} PermissionEx entries, expected {}",
                entries.len(),
                DATA_ACL.len()
            );
            for grant in DATA_ACL {
                let entry = entries
                    .iter()
                    .find(|entry| attribute(entry, "User") == Some(grant.account))
                    .unwrap_or_else(|| {
                        panic!(
                            "{component_id} has no ACL entry for {} — every folder carries its \
                             own copy, not an inherited one",
                            grant.account
                        )
                    });
                assert_eq!(
                    attribute(entry, "Inheritable").or(Some("yes")),
                    Some("yes"),
                    "{component_id}: {}'s rights must be inheritable, or the incident folders \
                     the service creates later are unprotected",
                    grant.account
                );
                if grant.full {
                    assert_eq!(
                        attribute(entry, "GenericAll"),
                        Some("yes"),
                        "{component_id}: {} needs full control",
                        grant.account
                    );
                } else {
                    for right in READ_RIGHTS {
                        assert_eq!(
                            attribute(entry, right),
                            Some("yes"),
                            "{component_id}: {} must keep {right} (the tray reads the \
                             quarantine's JSON artifacts)",
                            grant.account
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_standard_user_never_gets_a_write_right_on_the_data_folders() {
        // The whole point of the boundary: `Users` has to read, and must not be able to change
        // what BlackWall protects (or refuses to protect).
        let code = wxs_code();
        for (component_id, _) in DATA_FOLDER_COMPONENTS {
            for entry in permission_entries(component(&code, component_id)) {
                if attribute(&entry, "User") != Some("Users") {
                    continue;
                }
                for right in WRITE_RIGHTS {
                    assert!(
                        attribute(&entry, right).is_none_or(|value| value != "yes"),
                        "{component_id}: Users is granted {right} — a standard user could \
                         tamper with the allowlist, the rules or the intelligence database"
                    );
                }
            }
        }
    }

    #[test]
    fn the_start_menu_entry_launches_the_tray_and_is_removed_on_uninstall() {
        // Hardening wave 14. After an upgrade the tray is closed by the package and does not
        // come back until the next logon (an elevated MSI cannot start an unelevated Session 1
        // process), so the user needs a visible way to bring the icon back *now*. The entry
        // must start the tray with the user's own token — pointing it at the service would
        // start a second console process, and an advertised shortcut would launch the
        // installer's repair logic instead of the tray.
        let code = wxs_code();
        let block = component(&code, START_MENU_COMPONENT);

        let shortcut_start = block
            .find("<Shortcut")
            .unwrap_or_else(|| panic!("{START_MENU_COMPONENT} no longer declares a Shortcut"));
        let shortcut_end = block[shortcut_start..]
            .find("/>")
            .unwrap_or_else(|| panic!("unterminated Shortcut: {block}"));
        let shortcut = &block[shortcut_start..shortcut_start + shortcut_end];

        assert!(
            shortcut.contains(&format!("Target=\"{START_MENU_TARGET}\"")),
            "the Start-menu entry must target the tray: {shortcut}"
        );
        assert!(
            shortcut.contains("Name=\"BlackWall\""),
            "the entry is called BlackWall: {shortcut}"
        );
        assert!(
            !shortcut.contains("blackwall-svc"),
            "the Start menu must never launch the service binary: {shortcut}"
        );
        assert!(
            !shortcut.to_lowercase().contains("advertise=\"yes\""),
            "an advertised shortcut would run the MSI's repair instead of the tray: {shortcut}"
        );
        assert!(
            shortcut.contains("WorkingDirectory=\"INSTALLFOLDER\""),
            "the tray must start in its install folder: {shortcut}"
        );

        // The folder is authored under ProgramMenuFolder and cleaned up on uninstall.
        assert!(
            code.contains(&format!(
                "<Directory Id=\"{START_MENU_DIRECTORY}\" Name=\"BlackWall\""
            )),
            "the Start-menu folder is no longer declared under ProgramMenuFolder"
        );
        assert!(
            code.contains("<StandardDirectory Id=\"ProgramMenuFolder\">"),
            "the Start-menu folder must hang off the standard ProgramMenuFolder"
        );
        assert!(
            block.contains(&format!(
                "RemoveFolder Id=\"RemoveProgramMenuBlackWall\" Directory=\"{START_MENU_DIRECTORY}\" On=\"uninstall\""
            )) || (block.contains("<RemoveFolder") && block.contains("On=\"uninstall\"")),
            "the Start-menu folder must be removed on uninstall: {block}"
        );
        // A shortcut cannot be a component's key path unless it is advertised, so the
        // component carries a marker value instead (the documented WiX pattern).
        assert!(
            block.contains("KeyPath=\"yes\"") && block.contains("<RegistryValue"),
            "{START_MENU_COMPONENT} needs a key path of its own: {block}"
        );
    }

    #[test]
    fn the_start_menu_component_is_part_of_the_installed_feature() {
        // A component in a fragment that no feature references is compiled and never installed:
        // the MSI would build, the smoke test's table query would find the shortcut, and the
        // user would still have no Start-menu entry.
        let code = wxs_code();
        assert!(
            code.contains("<ComponentGroup Id=\"StartMenuComponents\""),
            "the Start-menu component group is gone"
        );
        assert!(
            code.contains("<ComponentGroupRef Id=\"StartMenuComponents\" />"),
            "no feature installs the Start-menu component group"
        );
    }

    #[test]
    fn the_installer_owns_no_per_user_folder() {
        // `%LOCALAPPDATA%` is the tray's, and the MSI must not claim it: an uninstall that
        // removed it would delete the user's recovered files, and a component that created it
        // would make the tray's write path look like an install artefact.
        let code = wxs_code();
        let lower = code.to_lowercase();
        assert!(
            !lower.contains("localappdata"),
            "the installer mentions LOCALAPPDATA — the per-user folder belongs to the tray \
             (crates/blackwall-tray/src/paths.rs), not to the package"
        );
        assert!(
            !lower.contains("recovered"),
            "the installer mentions the Recovered folder — that is user data"
        );
    }

    #[test]
    fn the_strip_keeps_code_and_drops_only_comments() {
        // A guard on the test harness itself: if `strip_xml_comments` ate code, every test
        // above would pass on an empty string.
        let code = wxs_code();
        assert!(code.contains("<Component Id=\"DataRootComponent\""));
        assert!(!code.contains("-->")); // no comment survived
        assert!(
            code.len() > 4_000,
            "the installer source is {} bytes",
            code.len()
        );
    }

    #[test]
    fn every_authored_installer_string_fits_the_package_code_page() {
        // WIX0311 (found in wave 14's first Windows run): a string in an authored element must be
        // representable in the MSI database's code page — 1252 unless `Package/@Codepage` says
        // otherwise — and a Korean `Description` on the Start-menu shortcut failed the build
        // with 311 instead of producing a package. Comments may say anything; attributes may not.
        let code = wxs_code();
        if let Some(line) = code.lines().find(|line| !line.is_ascii()) {
            panic!(
                "an authored element carries non-ASCII text, which the package's code page \
                 cannot hold (WIX0311): {}",
                line.trim()
            );
        }
    }
}
