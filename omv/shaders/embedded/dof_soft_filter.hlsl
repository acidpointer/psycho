sampler2D SourceTexture : register(s0);
#if DOF_NEAR_LAYER
sampler2D NearMask : register(s1);
#endif

float4 FocusTiming : register(c4);
float4 FilterData : register(c9);

struct PixelInput {
    float2 uv : TEXCOORD0;
};

void Accumulate(
    float2 uv,
    float baseWeight,
    float centerCoc,
    inout float4 valueSum,
    inout float weightSum
) {
    float4 value = tex2Dlod(SourceTexture, float4(saturate(uv), 0.0f, 0.0f));
#if DOF_NEAR_LAYER
    float compatibility = 1.0f;
#else
    float difference = abs(value.a - centerCoc);
    float floorWeight = saturate(2.0f - difference) * 0.04f;
    float compatibility = max(saturate(1.0f - difference * 3.0f), floorWeight);
    compatibility *= step(FilterData.w, value.a);
#endif
    compatibility *= compatibility;
    float weight = baseWeight * compatibility;
    valueSum += value * weight;
    weightSum += weight;
}

float4 Main(PixelInput input) : COLOR0 {
    float2 offset = FilterData.xy;
    float4 center = tex2Dlod(SourceTexture, float4(input.uv, 0.0f, 0.0f));
    if (center.a <= 0.001f) {
        return center;
    }
    // c4.w is one for Manual, which uses the authored full spacing.
    // Auto scales by the local circle of confusion. Keep the fraction
    // directly instead of multiplying and then dividing by the radius.
#if DOF_NEAR_LAYER
    float coc = tex2Dlod(NearMask, float4(input.uv, 0.0f, 0.0f)).r;
#else
    float coc = center.a;
#endif
    float filterMix = max(FocusTiming.w, smoothstep(2.0f, 4.0f, coc * FilterData.z));
    [branch]
    if (filterMix <= 0.0f) {
        return center;
    }
    offset *= saturate(max(FocusTiming.w, coc));
    float4 valueSum = center * 4.0f;
    float weightSum = 4.0f;
    Accumulate(input.uv + float2( offset.x, 0.0f), 1.0f, center.a, valueSum, weightSum);
    Accumulate(input.uv + float2(-offset.x, 0.0f), 1.0f, center.a, valueSum, weightSum);
    Accumulate(input.uv + float2(0.0f,  offset.y), 1.0f, center.a, valueSum, weightSum);
    Accumulate(input.uv + float2(0.0f, -offset.y), 1.0f, center.a, valueSum, weightSum);
#if DOF_SOFT_TAP_COUNT >= 9
    Accumulate(input.uv + float2( offset.x,  offset.y), 0.75f, center.a, valueSum, weightSum);
    Accumulate(input.uv + float2(-offset.x,  offset.y), 0.75f, center.a, valueSum, weightSum);
    Accumulate(input.uv + float2( offset.x, -offset.y), 0.75f, center.a, valueSum, weightSum);
    Accumulate(input.uv + float2(-offset.x, -offset.y), 0.75f, center.a, valueSum, weightSum);
#endif
#if DOF_SOFT_TAP_COUNT >= 13
    Accumulate(input.uv + float2( offset.x * 2.0f, 0.0f), 0.35f, center.a, valueSum, weightSum);
    Accumulate(input.uv + float2(-offset.x * 2.0f, 0.0f), 0.35f, center.a, valueSum, weightSum);
    Accumulate(input.uv + float2(0.0f,  offset.y * 2.0f), 0.35f, center.a, valueSum, weightSum);
    Accumulate(input.uv + float2(0.0f, -offset.y * 2.0f), 0.35f, center.a, valueSum, weightSum);
#endif
    float4 result = valueSum / max(weightSum, 0.0001f);
#if !DOF_NEAR_LAYER
    result.a = center.a;
#endif
    return lerp(center, result, filterMix);
}
