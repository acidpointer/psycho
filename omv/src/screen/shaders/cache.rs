//! Validate and publish reconstructible HLSL bytecode through atomic cache replacement.

use super::*;

/// Restore verified HLSL bytecode or compile and best-effort cache it locally.
///
/// This general screen-shader path may return valid compiler output if cache
/// publication fails. Native PBR uses the lower-level strict transaction
/// functions because its whole-catalog activation gate also requires every
/// cache publication to succeed.
pub(crate) fn load_or_compile_hlsl_cached(
    spec: HlslCacheSpec<'_>,
    source: &[u8],
) -> Result<CachedHlsl> {
    start_shader_cache_maintenance();

    match load_cached_hlsl(spec, source) {
        Ok(Some(bytecode)) => {
            return Ok(CachedHlsl {
                bytecode,
                origin: HlslCacheOrigin::Cache,
            });
        }
        Ok(None) => {}
        Err(err) => {
            let hash = hlsl_cache_hash(spec, source);
            let (path, _) = hlsl_cache_path(spec, hash);
            log::warn!(
                "[SHADER CACHE] Could not use '{}'; compiling in memory: {err:#}",
                path.display()
            );
        }
    }

    let bytecode = compile_hlsl_uncached(spec.source_name, source, spec.target)?;
    match commit_hlsl_cache(spec, source, &bytecode) {
        Ok(bytecode) => Ok(CachedHlsl {
            bytecode,
            origin: HlslCacheOrigin::Compiler,
        }),
        Err(err) => {
            let hash = hlsl_cache_hash(spec, source);
            let (path, _) = hlsl_cache_path(spec, hash);
            log::warn!(
                "[SHADER CACHE] Could not persist '{}': {err:#}",
                path.display()
            );
            Ok(CachedHlsl {
                bytecode,
                origin: HlslCacheOrigin::Compiler,
            })
        }
    }
}

/// Load and strictly validate one content-addressed HLSL cache entry.
///
/// Invalid entries are removed so a background preparation owner can rebuild
/// them. The global cache lock serializes publication and validation only;
/// callers must never invoke this function from a render callback.
pub(crate) fn load_cached_hlsl(spec: HlslCacheSpec<'_>, source: &[u8]) -> Result<Option<Vec<u32>>> {
    let hash = hlsl_cache_hash(spec, source);
    let (path, _) = hlsl_cache_path(spec, hash);
    let _cache_io = HLSL_CACHE_IO.lock();
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to read shader cache {}", path.display()));
        }
    };

    match decode_cached_hlsl(&bytes, spec.target, hash) {
        Ok(bytecode) => Ok(Some(bytecode)),
        Err(err) => {
            log::warn!(
                "[SHADER CACHE] Rejecting invalid cache '{}': {err:#}",
                path.display()
            );
            fs::remove_file(&path).with_context(|| {
                format!("failed to remove invalid shader cache {}", path.display())
            })?;
            Ok(None)
        }
    }
}

/// Compile and validate HLSL without consulting or mutating the disk cache.
///
/// Compilation is CPU-only but potentially expensive. Production callers are
/// required to run it from a named background preparation worker.
pub(crate) fn compile_hlsl_uncached(
    source_name: &str,
    source: &[u8],
    target: &str,
) -> Result<Vec<u32>> {
    let bytecode = compile_hlsl_bytes(source_name, source, target)?;
    validate_shader_bytecode(&bytecode, target)?;
    Ok(bytecode)
}

/// Atomically publish bytecode and return the independently verified payload.
///
/// The cache is reconstructible, so publication guarantees process-visible
/// atomicity and validation rather than power-loss durability. A missing or
/// incomplete entry after interruption is rejected and rebuilt on the next
/// inventory. This avoids serializing cold-cache preparation on one physical
/// disk flush per shader.
pub(crate) fn commit_hlsl_cache(
    spec: HlslCacheSpec<'_>,
    source: &[u8],
    bytecode: &[u32],
) -> Result<Vec<u32>> {
    validate_shader_bytecode(&bytecode, spec.target)?;
    let hash = hlsl_cache_hash(spec, source);
    let (path, _) = hlsl_cache_path(spec, hash);
    let _cache_io = HLSL_CACHE_IO.lock();
    publish_shader_cache(&path, bytecode, hash, spec.target)?;
    let persisted = fs::read(&path)
        .with_context(|| format!("failed to reopen shader cache {}", path.display()))?;
    let verified = decode_cached_hlsl(&persisted, spec.target, hash)
        .with_context(|| format!("failed to verify shader cache {}", path.display()))?;
    Ok(verified)
}

/// Start the process-wide cache-budget cleanup worker at most once.
///
/// Cleanup owns only reconstructible files and never blocks a render callback.
pub(crate) fn start_shader_cache_maintenance() {
    HLSL_CACHE_CLEANUP.call_once(|| {
        if let Err(err) = std::thread::Builder::new()
            .name("omv-shader-cache".to_owned())
            .spawn(cleanup_shader_cache_budget)
        {
            log::warn!("[SHADER CACHE] Could not start automatic cleanup: {err}");
        }
    });
}

pub(super) fn hlsl_cache_hash(spec: HlslCacheSpec<'_>, source: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    hash = fnv1a_hash_component(hash, HLSL_CACHE_REVISION);
    hash = fnv1a_hash_component(hash, &HLSL_COMPILER_FLAGS.to_le_bytes());
    hash = fnv1a_hash_component(hash, spec.namespace.as_bytes());
    hash = fnv1a_hash_component(hash, spec.family.unwrap_or("").as_bytes());
    hash = fnv1a_hash_component(hash, spec.cache_label.as_bytes());
    hash = fnv1a_hash_component(hash, spec.cache_tag.as_bytes());
    hash = fnv1a_hash_component(hash, spec.contract_revision);
    hash = fnv1a_hash_component(hash, spec.source_name.as_bytes());
    hash = fnv1a_hash_component(hash, spec.target.as_bytes());
    hash = fnv1a_hash_component(hash, source);
    hash
}

pub(super) fn hlsl_cache_path(spec: HlslCacheSpec<'_>, hash: u64) -> (PathBuf, String) {
    let mut path = shader_cache_root();
    path.push(sanitize_cache_component(spec.namespace));
    if let Some(family) = spec.family {
        path.push(sanitize_cache_component(family));
    }
    let identity_hash = hlsl_cache_identity_hash(spec);
    let prefix = format!(
        "{}_{}_{identity_hash:016x}_",
        sanitize_cache_component(spec.cache_label),
        sanitize_cache_component(spec.cache_tag)
    );
    path.push(format!("{prefix}{hash:016x}.cso"));
    (path, prefix)
}

fn hlsl_cache_identity_hash(spec: HlslCacheSpec<'_>) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    hash = fnv1a_hash_component(hash, spec.namespace.as_bytes());
    hash = fnv1a_hash_component(hash, spec.family.unwrap_or("").as_bytes());
    hash = fnv1a_hash_component(hash, spec.cache_label.as_bytes());
    hash = fnv1a_hash_component(hash, spec.cache_tag.as_bytes());
    hash = fnv1a_hash_component(hash, spec.source_name.as_bytes());
    fnv1a_hash_component(hash, spec.target.as_bytes())
}

fn fnv1a_hash_component(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in (bytes.len() as u64).to_le_bytes().iter().chain(bytes) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub(super) fn fnv1a_hash_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn shader_cache_root() -> PathBuf {
    let mut path = PathBuf::from(crate::config::CONFIG_PATH);
    let _ = path.pop();
    path.push("cache");
    path
}

pub(super) fn sanitize_cache_component(value: &str) -> String {
    let sanitized: String = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    if sanitized.is_empty() {
        "shader".to_owned()
    } else {
        sanitized
    }
}

pub(super) fn decode_cached_hlsl(
    bytes: &[u8],
    target: &str,
    expected_source_hash: u64,
) -> Result<Vec<u32>> {
    if bytes.len() > HLSL_CACHE_MAX_FILE_BYTES {
        anyhow::bail!("shader bytecode exceeds the cache size limit");
    }
    if bytes.len() < HLSL_CACHE_HEADER_BYTES || &bytes[..8] != HLSL_CACHE_MAGIC {
        anyhow::bail!("shader cache header is missing or invalid");
    }
    let format = u32::from_le_bytes(bytes[8..12].try_into()?);
    if format != HLSL_CACHE_FORMAT {
        anyhow::bail!("unsupported shader cache format {format}");
    }
    let expected_version = shader_version_token(target)?;
    let stored_version = u32::from_le_bytes(bytes[12..16].try_into()?);
    if stored_version != expected_version {
        anyhow::bail!("shader cache stage does not match {target}");
    }
    let source_hash = u64::from_le_bytes(bytes[16..24].try_into()?);
    if source_hash != expected_source_hash {
        anyhow::bail!("shader cache source contract does not match its path");
    }
    let payload_hash = u64::from_le_bytes(bytes[24..32].try_into()?);
    let word_count = u32::from_le_bytes(bytes[32..36].try_into()?) as usize;
    let payload = &bytes[HLSL_CACHE_HEADER_BYTES..];
    let expected_bytes = word_count
        .checked_mul(std::mem::size_of::<u32>())
        .context("shader cache word count overflowed")?;
    if payload.len() != expected_bytes {
        anyhow::bail!("shader cache payload length does not match its header");
    }
    if fnv1a_hash_bytes(0xcbf29ce484222325, payload) != payload_hash {
        anyhow::bail!("shader cache payload checksum does not match");
    }
    let bytecode = dword_aligned_shader_bytecode(payload)?;
    validate_shader_bytecode(&bytecode, target)?;
    Ok(bytecode)
}

fn validate_shader_bytecode(bytecode: &[u32], target: &str) -> Result<()> {
    let expected_version = shader_version_token(target)?;
    if bytecode.first().copied() != Some(expected_version) {
        anyhow::bail!("shader stage token does not match {target}");
    }
    if bytecode.last().copied() != Some(0x0000_FFFF) {
        anyhow::bail!("shader bytecode has no terminal END token");
    }
    Ok(())
}

fn shader_version_token(target: &str) -> Result<u32> {
    if target.starts_with("vs_") {
        Ok(0xFFFE_0300)
    } else if target.starts_with("ps_") {
        Ok(0xFFFF_0300)
    } else {
        anyhow::bail!("unsupported cached shader target '{target}'")
    }
}

fn publish_shader_cache(
    path: &Path,
    bytecode: &[u32],
    source_hash: u64,
    target: &str,
) -> Result<()> {
    let parent = path
        .parent()
        .context("shader cache path has no parent directory")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create shader cache {}", parent.display()))?;

    let bytes = encode_cached_hlsl(bytecode, source_hash)?;
    let temp_id = HLSL_CACHE_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("shader.cso");
    let temporary = parent.join(format!(".{file_name}.tmp-{}-{temp_id}", std::process::id()));
    let mut file = fs::File::create(&temporary)
        .with_context(|| format!("failed to create shader cache {}", temporary.display()))?;
    file.write_all(&bytes)
        .with_context(|| format!("failed to write shader cache {}", temporary.display()))?;
    // Do not call sync_all here. The envelope is disposable and self-validating,
    // while a forced durable flush serializes every cold-cache compiler worker
    // behind storage latency. Rename plus immediate readback proves the bytes
    // visible to this process; interruption recovery is the next inventory.
    drop(file);
    if let Err(err) = fs::rename(&temporary, path) {
        if path.exists() {
            let validation = fs::read(path)
                .with_context(|| format!("failed to verify shader cache {}", path.display()))
                .and_then(|existing| {
                    decode_cached_hlsl(&existing, target, source_hash).with_context(|| {
                        format!("competing shader cache '{}' is invalid", path.display())
                    })
                });
            let _ = fs::remove_file(&temporary);
            validation?;
            return Ok(());
        }
        let _ = fs::remove_file(&temporary);
        return Err(err)
            .with_context(|| format!("failed to publish shader cache {}", path.display()));
    }
    Ok(())
}

pub(super) fn encode_cached_hlsl(bytecode: &[u32], source_hash: u64) -> Result<Vec<u8>> {
    let stage = *bytecode.first().context("shader bytecode is empty")?;
    let word_count = u32::try_from(bytecode.len()).context("shader cache is too large")?;
    let mut payload = Vec::with_capacity(std::mem::size_of_val(bytecode));
    for word in bytecode {
        payload.extend_from_slice(&word.to_le_bytes());
    }
    let payload_hash = fnv1a_hash_bytes(0xcbf29ce484222325, &payload);
    let mut bytes = Vec::with_capacity(HLSL_CACHE_HEADER_BYTES + payload.len());
    bytes.extend_from_slice(HLSL_CACHE_MAGIC);
    bytes.extend_from_slice(&HLSL_CACHE_FORMAT.to_le_bytes());
    bytes.extend_from_slice(&stage.to_le_bytes());
    bytes.extend_from_slice(&source_hash.to_le_bytes());
    bytes.extend_from_slice(&payload_hash.to_le_bytes());
    bytes.extend_from_slice(&word_count.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&payload);
    Ok(bytes)
}

fn cleanup_shader_cache_budget() {
    let _cache_io = HLSL_CACHE_IO.lock();
    let root = shader_cache_root();
    let mut files = Vec::new();
    let mut obsolete_removed = 0usize;
    collect_shader_cache_files(&root, &mut files, &mut obsolete_removed);
    if obsolete_removed != 0 {
        log::debug!(
            "[SHADER CACHE] Removed {obsolete_removed} obsolete cache or temporary file(s)"
        );
    }
    let mut total_bytes = files.iter().map(|entry| entry.1).sum::<u64>();
    if total_bytes <= HLSL_CACHE_MAX_BYTES {
        return;
    }

    files.sort_by_key(|entry| entry.2);
    let original_count = files.len();
    let original_bytes = total_bytes;
    let mut remaining = files.len();
    let mut removed = 0usize;
    for (path, size, _) in files {
        if total_bytes <= HLSL_CACHE_RETAIN_BYTES {
            break;
        }
        if fs::remove_file(path).is_ok() {
            remaining -= 1;
            total_bytes = total_bytes.saturating_sub(size);
            removed += 1;
        }
    }
    if removed != 0 {
        log::debug!(
            "[SHADER CACHE] Removed {removed} stale entries ({} files/{} bytes -> {remaining}/{total_bytes})",
            original_count,
            original_bytes
        );
    }
}

fn collect_shader_cache_files(
    path: &Path,
    files: &mut Vec<(PathBuf, u64, SystemTime)>,
    obsolete_removed: &mut usize,
) {
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_dir() {
            collect_shader_cache_files(&path, files, obsolete_removed);
        } else if metadata.is_file() {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name.contains(".tmp-") {
                if shader_cache_temp_is_stale(&metadata) && fs::remove_file(path).is_ok() {
                    *obsolete_removed += 1;
                }
            } else if name.ends_with(".cso") {
                if shader_cache_has_current_header(&path) {
                    if !is_native_pbr_cache_path(&path) {
                        files.push((
                            path,
                            metadata.len(),
                            metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                        ));
                    }
                } else {
                    if fs::remove_file(path).is_ok() {
                        *obsolete_removed += 1;
                    }
                }
            }
        }
    }
}

fn is_native_pbr_cache_path(path: &Path) -> bool {
    path.components()
        .any(|component| component.as_os_str() == "native_pbr")
}

fn shader_cache_has_current_header(path: &Path) -> bool {
    let mut header = [0u8; 12];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && &header[..8] == HLSL_CACHE_MAGIC
        && u32::from_le_bytes(header[8..12].try_into().expect("four-byte cache format"))
            == HLSL_CACHE_FORMAT
}

fn shader_cache_temp_is_stale(metadata: &fs::Metadata) -> bool {
    metadata
        .modified()
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age.as_secs() >= HLSL_CACHE_STALE_TEMP_SECONDS)
}
