use super::DEFAULT_MOUNT;

// Core owns this discovery path; retain the codec oracle only in tests.
const DEFAULT_METADATA: &str = "/.well-known/oauth-protected-resource/mcp";

#[test]
fn the_default_mount_is_the_codecs_own() {
    assert_eq!(DEFAULT_MOUNT, "/mcp");

    assert_eq!(
        DEFAULT_METADATA,
        crate::codec::protected_resource_metadata_path(DEFAULT_MOUNT)
    );
}

#[test]
fn the_discovery_path_is_composed_from_the_mount() {
    let moved = crate::codec::protected_resource_metadata_path("/elsewhere");
    assert_ne!(moved, DEFAULT_METADATA);
    assert!(moved.ends_with("/elsewhere"));
}
