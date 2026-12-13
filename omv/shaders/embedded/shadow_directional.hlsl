// Adapted from New Vegas Reloaded's ShadowMap.pso.hlsl (GPL-3.0-or-later).
float4 ShadowData : register(c0);
sampler2D DiffuseMap : register(s0);

struct PixelInput {
    float4 shadowPosition : TEXCOORD0;
    float2 uv : TEXCOORD1;
};

float4 Main(PixelInput input) : COLOR0 {
    if (ShadowData.y > 0.5f) {
        float4 diffuse = tex2D(DiffuseMap, input.uv);
        clip(diffuse.a - 0.5f);
    }
#if OMV_ACTOR_DEPTH_COVERAGE
    float depth = saturate(input.shadowPosition.z / input.shadowPosition.w);
    // Actor targets store linear depth plus coverage. With four-sample
    // rasterization each covered sample writes `(depth, 1)` and the black
    // clear supplies `(0, 0)`; resolve and bilinear filtering then retain
    // a valid coverage-weighted mean instead of corrupting EVSM moments.
    return float4(depth, 1.0f, 0.0f, 0.0f);
#else
    // Static cascades are depth-only: color writes are disabled and the
    // supersampled hardware depth is converted to EVSM4 moments afterwards
    // by shadow_directional_moments.hlsl. Only the cutout above matters.
    return 0.0f;
#endif
}
