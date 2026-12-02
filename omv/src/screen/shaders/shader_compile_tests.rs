use super::{
    HLSL_CACHE_HEADER_BYTES, HlslCacheSpec, assert_hlsl_compiles, compile_hlsl_source_target,
    decode_cached_hlsl, encode_cached_hlsl, hlsl_cache_hash, hlsl_cache_path,
    sanitize_cache_component,
};

const DEPTH_AWARE_CAS: &[u8] = include_bytes!("../../../shaders/runtime/01_depth_aware_cas.hlsl");
const CACHE_TEST_SHADER: &[u8] =
    b"float4 Main(float2 uv : TEXCOORD0) : COLOR0 { return float4(uv, 0.0, 1.0); }";

fn cache_spec() -> HlslCacheSpec<'static> {
    HlslCacheSpec {
        namespace: "native_pbr",
        family: Some("object"),
        cache_label: "SLS2000_p",
        source_name: "SLS2000_p",
        target: "ps_3_0",
        cache_tag: "pso",
        contract_revision: b"pbr-v1",
    }
}

#[test]
fn bundled_runtime_shaders_compile() {
    assert_hlsl_compiles("01_depth_aware_cas.hlsl", DEPTH_AWARE_CAS, "ps_3_0");
}

#[test]
fn cache_key_invalidates_every_shader_contract_input() {
    let spec = cache_spec();
    let hash = hlsl_cache_hash(spec, CACHE_TEST_SHADER);

    for changed in [
        HlslCacheSpec {
            namespace: "embedded",
            ..spec
        },
        HlslCacheSpec {
            family: Some("terrain"),
            ..spec
        },
        HlslCacheSpec {
            cache_label: "SLS2001_p",
            ..spec
        },
        HlslCacheSpec {
            source_name: "generated-SLS2000-p",
            ..spec
        },
        HlslCacheSpec {
            target: "vs_3_0",
            ..spec
        },
        HlslCacheSpec {
            cache_tag: "variant",
            ..spec
        },
        HlslCacheSpec {
            contract_revision: b"pbr-v2",
            ..spec
        },
    ] {
        assert_ne!(hash, hlsl_cache_hash(changed, CACHE_TEST_SHADER));
    }
    assert_ne!(hash, hlsl_cache_hash(spec, b"changed source"));
}

#[test]
fn cache_envelope_rejects_corruption_wrong_stage_and_stale_source() {
    let bytecode = compile_hlsl_source_target("cache-test", CACHE_TEST_SHADER, "ps_3_0")
        .expect("cache test shader");
    let source_hash = hlsl_cache_hash(cache_spec(), CACHE_TEST_SHADER);
    let encoded = encode_cached_hlsl(&bytecode, source_hash).expect("cache envelope");
    assert_eq!(
        decode_cached_hlsl(&encoded, "ps_3_0", source_hash).expect("valid cache"),
        bytecode
    );

    let mut corrupted = encoded.clone();
    corrupted[HLSL_CACHE_HEADER_BYTES] ^= 0x40;
    assert!(decode_cached_hlsl(&corrupted, "ps_3_0", source_hash).is_err());
    assert!(decode_cached_hlsl(&encoded, "vs_3_0", source_hash).is_err());
    assert!(decode_cached_hlsl(&encoded, "ps_3_0", source_hash ^ 1).is_err());
    assert!(decode_cached_hlsl(&encoded[..encoded.len() - 1], "ps_3_0", source_hash).is_err());

    let mut missing_end = bytecode;
    *missing_end.last_mut().expect("END token") = 0;
    let missing_end = encode_cached_hlsl(&missing_end, source_hash).expect("cache envelope");
    assert!(decode_cached_hlsl(&missing_end, "ps_3_0", source_hash).is_err());
}

#[test]
fn cache_paths_are_safe_and_revisions_replace_only_the_same_logical_shader() {
    assert_eq!(
        sanitize_cache_component("fog/pass:0.hlsl"),
        "fog_pass_0_hlsl"
    );
    assert_eq!(sanitize_cache_component(""), "shader");
    assert_eq!(sanitize_cache_component(&"x".repeat(200)).len(), 96);

    let spec = cache_spec();
    let hash = hlsl_cache_hash(spec, CACHE_TEST_SHADER);
    let (path, prefix) = hlsl_cache_path(spec, hash);
    let revised = HlslCacheSpec {
        contract_revision: b"pbr-v2",
        ..spec
    };
    let (revised_path, revised_prefix) =
        hlsl_cache_path(revised, hlsl_cache_hash(revised, CACHE_TEST_SHADER));
    assert_ne!(path, revised_path);
    assert_eq!(prefix, revised_prefix);
    assert!(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(&prefix)
    );
}
