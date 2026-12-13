// Convert supersampled static-caster depth into one FP16 EVSM4 texel.
//
// Static cascades rasterize depth only, at twice the map resolution on each
// axis. Each map texel owns the 2x2 block of depth samples beneath it; their
// warped moments are averaged here, which is the same per-sample mean a
// four-sample resolve of per-sample moments produces, without storing,
// clearing, or resolving a multisampled FP16 color target. A cleared sample
// holds depth 1.0 and therefore yields the exact far moments.
float4 SampleOffset : register(c0); // xy: half a depth texel in source UV

sampler2D CasterDepth : register(s0); // INTZ, point sampled

struct PixelInput { float2 uv : TEXCOORD0; };

float4 Main(PixelInput input) : COLOR0 {
    float2 offset = SampleOffset.xy;
    float4 depth = float4(
        tex2Dlod(CasterDepth, float4(input.uv - offset, 0.0f, 0.0f)).r,
        tex2Dlod(CasterDepth, float4(input.uv + float2(offset.x, -offset.y), 0.0f, 0.0f)).r,
        tex2Dlod(CasterDepth, float4(input.uv + float2(-offset.x, offset.y), 0.0f, 0.0f)).r,
        tex2Dlod(CasterDepth, float4(input.uv + offset, 0.0f, 0.0f)).r);
    float4 normalized = saturate(depth) * 2.0f - 1.0f;
    // FP16 EVSM must clamp its positive exponent to avoid overflow.
    float4 positive = exp(5.54f * normalized);
    float4 negative = -exp(-5.0f * normalized);
    return float4(
        dot(positive, 0.25f),
        dot(negative, 0.25f),
        dot(positive * positive, 0.25f),
        dot(negative * negative, 0.25f));
}
