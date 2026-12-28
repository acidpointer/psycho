sampler2D PrefilterTexture : register(s0);
sampler2D FullCoc : register(s1);

float4 ScreenData : register(c0);
float4 RadiusData : register(c6);
float4 TargetData : register(c8);

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float2 Rotate(float2 value, float2 rotation) {
    return float2(
        value.x * rotation.x - value.y * rotation.y,
        value.x * rotation.y + value.y * rotation.x
    );
}

float2 PixelRotation(float2 pixel) {
    float2 value = frac(float2(
        dot(pixel, float2(0.06711056f, 0.00583715f)),
        dot(pixel, float2(0.75487766f, 0.56984030f))
    )) * 2.0f - 1.0f;
    float lengthSquared = dot(value, value);
    return lengthSquared > 0.0001f ? value * rsqrt(lengthSquared) : float2(1.0f, 0.0f);
}

void AccumulateFar(
    float2 uv,
    float2 tap,
    float2 rotation,
    float2 radiusUv,
    float ringRadius,
    float centerCoc,
    float radiusPerCoc,
    inout float3 colorSum,
    inout float weightSum
) {
// Manual 12-tap gathers retain their original 0.68 outer ring.
#if DOF_TAP_COUNT == 12 && DOF_LAYER_AWARE
    tap *= 1.0f / 0.68f;
#endif
    float2 sampleUv = saturate(uv + Rotate(tap, rotation) * radiusUv);
#if DOF_LAYER_AWARE
    // The paired prefilter texel contains color from its own layer. Its
    // signed CoC also rejects foreground and protected viewmodel donors.
    float4 donor = tex2Dlod(PrefilterTexture, float4(sampleUv, 0.0f, 0.0f));
    float sampleCoc = max(donor.a, 0.0f);
#else
    float sampleCoc = max(tex2Dlod(FullCoc, float4(sampleUv, 0.0f, 0.0f)).r, 0.0f);
#endif
    float ringDistance = length(tap) * ringRadius;
    float sampleRadius = radiusPerCoc * sampleCoc;
#if DOF_LAYER_AWARE
    float coverage = saturate((sampleRadius - max(ringDistance - 1.0f, 0.5f)) * 0.5f);
#else
    float coverage = saturate(min(sampleRadius, (sampleRadius - ringDistance + 2.0f) * 0.25f));
#endif
    // A nearer far-field donor can soften its silhouette over a farther
    // receiver wherever the donor disk reaches. Keep the compatibility ramp
    // for farther donors, which would otherwise bleed over a nearer one.
    float plane = saturate((1.0f + centerCoc * 2.5f) - sampleCoc * 2.5f);
    plane *= plane;
    float radiusSquared = dot(tap, tap);
    float roundSpatial = saturate(1.15f - radiusSquared * 0.35f);
#if DOF_SOFT_SHAPE
    float softSpatial = exp2(-radiusSquared * 1.8f);
    float spatial = lerp(roundSpatial, softSpatial, saturate(RadiusData.z));
#else
    float spatial = roundSpatial;
#endif
    float weight = coverage * plane * spatial;
#if DOF_LAYER_AWARE
    colorSum += donor.rgb * weight;
#else
    colorSum += tex2Dlod(PrefilterTexture, float4(sampleUv, 0.0f, 0.0f)).rgb * weight;
#endif
    weightSum += weight;
}

float4 Main(PixelInput input) : COLOR0 {
    float4 center = tex2Dlod(PrefilterTexture, float4(input.uv, 0.0f, 0.0f));
#if DOF_LAYER_AWARE
    float centerCoc = max(center.a, 0.0f);
#else
    float centerCoc = max(tex2Dlod(FullCoc, float4(input.uv, 0.0f, 0.0f)).r, 0.0f);
    if (centerCoc > 1.0f) {
        return 0.0f;
    }
#endif
    float radiusPerCoc = RadiusData.y;
    float centerRadius = radiusPerCoc * centerCoc;
    if (centerCoc <= 0.001f || centerRadius <= 0.001f) {
        return float4(center.rgb, centerCoc);
    }

#if DOF_LAYER_AWARE
    float gatherMix = smoothstep(2.0f, 4.0f, centerRadius);
    [branch]
    if (centerRadius <= 2.0f) {
        return float4(center.rgb, centerCoc);
    }
#endif
    float2 pixel = floor(input.uv * TargetData.xy);
#if DOF_SOFT_SHAPE
    float2 rotation = float2(1.0f, 0.0f);
#else
    float2 rotation = PixelRotation(pixel);
#endif
    float2 radiusUv = centerRadius * ScreenData.zw;

    float3 colorSum = center.rgb * 1.5f;
    float weightSum = 1.5f;
#define FAR_TAP(x, y) AccumulateFar(input.uv, float2(x, y), rotation, \
    radiusUv, centerRadius, centerCoc, radiusPerCoc, colorSum, weightSum)
    FAR_TAP( 0.0000f,  0.3000f);
    FAR_TAP( 0.2598f,  0.1500f);
    FAR_TAP( 0.2598f, -0.1500f);
    FAR_TAP( 0.0000f, -0.3000f);
    FAR_TAP(-0.2598f, -0.1500f);
    FAR_TAP(-0.2598f,  0.1500f);
    FAR_TAP( 0.0000f,  0.6800f);
    FAR_TAP( 0.5889f,  0.3400f);
    FAR_TAP( 0.5889f, -0.3400f);
    FAR_TAP( 0.0000f, -0.6800f);
    FAR_TAP(-0.5889f, -0.3400f);
    FAR_TAP(-0.5889f,  0.3400f);
#if DOF_TAP_COUNT >= 16
    FAR_TAP( 0.5000f,  0.0000f);
    FAR_TAP( 0.0000f,  0.5000f);
    FAR_TAP(-0.5000f,  0.0000f);
    FAR_TAP( 0.0000f, -0.5000f);
#endif
#if DOF_TAP_COUNT >= 24
    FAR_TAP( 0.9239f,  0.3827f);
    FAR_TAP( 0.3827f,  0.9239f);
    FAR_TAP(-0.3827f,  0.9239f);
    FAR_TAP(-0.9239f,  0.3827f);
    FAR_TAP(-0.9239f, -0.3827f);
    FAR_TAP(-0.3827f, -0.9239f);
    FAR_TAP( 0.3827f, -0.9239f);
    FAR_TAP( 0.9239f, -0.3827f);
#endif
#if DOF_TAP_COUNT >= 36
    FAR_TAP( 0.8114f,  0.2174f);
    FAR_TAP( 0.5940f,  0.5940f);
    FAR_TAP( 0.2174f,  0.8114f);
    FAR_TAP(-0.2174f,  0.8114f);
    FAR_TAP(-0.5940f,  0.5940f);
    FAR_TAP(-0.8114f,  0.2174f);
    FAR_TAP(-0.8114f, -0.2174f);
    FAR_TAP(-0.5940f, -0.5940f);
    FAR_TAP(-0.2174f, -0.8114f);
    FAR_TAP( 0.2174f, -0.8114f);
    FAR_TAP( 0.5940f, -0.5940f);
    FAR_TAP( 0.8114f, -0.2174f);
#endif
    float3 color = colorSum / max(weightSum, 0.0001f);
#if DOF_LAYER_AWARE
    color = lerp(center.rgb, color, gatherMix);
#endif
    return float4(color, centerCoc);
}
