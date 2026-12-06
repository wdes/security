use std::path::{Component, Path, PathBuf};

/// Path handling for the two routes that serve files off disk.
///
/// `File::new` takes a path and does no traversal checking of its own, so a
/// request for `/collections/../../etc/passwd` would be served happily. This
/// keeps the Rocket server's `SecurePath`: every segment has to be a plain
/// name, and the result has to stay under the configured directory.
#[must_use]
pub fn resolve(base: &str, segments: &[&str]) -> Option<PathBuf> {
    let mut path = PathBuf::from(base);

    for segment in segments {
        let candidate = Path::new(segment);

        // One component, and a normal one: no `..`, no `/`, no `.` , no
        // leading separator, no Windows drive letter.
        let mut components = candidate.components();
        match (components.next(), components.next()) {
            (Some(Component::Normal(name)), None) if !name.is_empty() => path.push(name),
            _ => return None,
        }

        // Reject anything with a NUL, which the filesystem would truncate at.
        if segment.contains('\0') {
            return None;
        }
    }

    // Belt and braces: if anything ever slips through, it still has to be
    // inside the base directory.
    let base = Path::new(base).canonicalize().ok()?;
    let resolved = path.canonicalize().ok()?;

    resolved.starts_with(&base).then_some(resolved)
}
