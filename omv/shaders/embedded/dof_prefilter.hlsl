sampler2D SceneColor : register(s0);
sampler2D FullCoc : register(s1);

float4 ScreenData : register(c0);

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float3 ToLinear(float3 color) {
    // Keep this paired with ToSrgb in dof_compose.hlsl. A matched gamma-2
    // approximation preserves the original scene exactly at the focus plane.
    return color * color;
}

float CocWeight(float centerCoc, float sampleCoc) {
    float difference = abs(sampleCoc - centerCoc);
    float samePlane = saturate(1.0f - difference * 3.5f);
    samePlane *= samePlane;
    bool oppositeNearPlane = (centerCoc < -0.001f) != (sampleCoc < -0.001f);
#if DOF_LAYER_AWARE
    return oppositeNearPlane ? 0.0f : samePlane;
#else
    float floorWeight = saturate(2.0f - difference) * 0.08f;
    return oppositeNearPlane ? samePlane * 0.04f : max(samePlane, floorWeight);
#endif
}

void Accumulate(
    float2 uv,
    float centerCoc,
    float baseWeight,
    inout float3 colorSum,
    inout float weightSum
) {
    uv = saturate(uv);
    float2 sampleBlur = tex2Dlod(FullCoc, float4(uv, 0.0f, 0.0f)).rg;
    float weight = baseWeight * CocWeight(centerCoc, sampleBlur.r);
#if DOF_LAYER_AWARE
    weight *= step(0.0f, sampleBlur.g);
#endif
    colorSum += ToLinear(tex2Dlod(SceneColor, float4(uv, 0.0f, 0.0f)).rgb) * weight;
    weightSum += weight;
}

float4 Main(PixelInput input) : COLOR0 {
#if DOF_LAYER_AWARE
    float2 centerBlur = tex2Dlod(FullCoc, float4(input.uv, 0.0f, 0.0f)).rg;
    if (centerBlur.g < 0.0f) {
        return 0.0f;
    }
    // Reconstruct the bilinear footprint explicitly so both point samplers
    // read the same texel and its color is weighted only after classification.
    float2 pixel = input.uv * ScreenData.xy - 0.5f;
    float2 base = floor(pixel);
    float2 blend = pixel - base;
    float2 uv = (base + 0.5f) * ScreenData.zw;
    float3 colorSum = 0.0f;
    float weightSum = 0.0f;
    Accumulate(uv, centerBlur.r, (1.0f - blend.x) * (1.0f - blend.y), colorSum, weightSum);
    Accumulate(uv + float2(ScreenData.z, 0.0f), centerBlur.r, blend.x * (1.0f - blend.y), colorSum, weightSum);
    Accumulate(uv + float2(0.0f, ScreenData.w), centerBlur.r, (1.0f - blend.x) * blend.y, colorSum, weightSum);
    Accumulate(uv + ScreenData.zw, centerBlur.r, blend.x * blend.y, colorSum, weightSum);
    return float4(colorSum / max(weightSum, 0.0001f), centerBlur.r);
#else
    float centerCoc = tex2Dlod(FullCoc, float4(input.uv, 0.0f, 0.0f)).r;
    float2 offset = ScreenData.zw * 0.5f;
    float3 colorSum = 0.0f;
    float weightSum = 0.0f;
    Accumulate(input.uv, centerCoc, 2.0f, colorSum, weightSum);
    Accumulate(input.uv + float2(-offset.x, -offset.y), centerCoc, 1.0f, colorSum, weightSum);
    Accumulate(input.uv + float2( offset.x, -offset.y), centerCoc, 1.0f, colorSum, weightSum);
    Accumulate(input.uv + float2(-offset.x,  offset.y), centerCoc, 1.0f, colorSum, weightSum);
    Accumulate(input.uv + float2( offset.x,  offset.y), centerCoc, 1.0f, colorSum, weightSum);
    return float4(colorSum / max(weightSum, 0.0001f), centerCoc);
#endif
}
