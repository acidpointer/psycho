sampler2D PrefilterTexture : register(s0);
sampler2D DilatedNearCoc : register(s1);
sampler2D FullCoc : register(s2);
sampler2D SceneColor : register(s3);

float4 ScreenData : register(c0);
float4 RadiusData : register(c6);
float4 DistantData : register(c7);
float4 TargetData : register(c8);

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float4 GatherNearFootprint(float2 uv) {
    float2 pixel = uv * ScreenData.xy - 0.5f;
    float2 base = floor(pixel);
    float2 blend = pixel - base;
    float4 layer = 0.0f;
    [loop]
    for (int tap = 0; tap < 4; ++tap) {
        float2 corner = float2(tap % 2, tap / 2);
        float2 weights = lerp(1.0f - blend, blend, corner);
        float2 donorUv = saturate((base + corner + 0.5f) * ScreenData.zw);
        float radius = RadiusData.x * saturate(-tex2Dlod(FullCoc, float4(donorUv, 0.0f, 0.0f)).r);
        float coverage = weights.x * weights.y * saturate((radius - 0.5f) * 0.5f);
        float3 color = tex2Dlod(SceneColor, float4(donorUv, 0.0f, 0.0f)).rgb;
        layer += float4(color * color, 1.0f) * coverage;
    }
    return layer;
}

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

void AccumulateNear(
    float2 uv,
    float2 tap,
    float2 rotation,
    float2 radiusUv,
    float ringRadius,
    inout float3 colorSum,
    inout float nearWeightSum,
    inout float spatialWeightSum
) {
// Manual 12-tap gathers retain their original 0.68 outer ring.
#if DOF_TAP_COUNT == 12 && DOF_LAYER_AWARE
    tap *= 1.0f / 0.68f;
#endif
    float2 sampleUv = saturate(uv + Rotate(tap, rotation) * radiusUv);
    float nearCoc = saturate(-tex2Dlod(FullCoc, float4(sampleUv, 0.0f, 0.0f)).r);
    float ringDistance = length(tap) * ringRadius;
    float sampleRadius = RadiusData.x * nearCoc;
#if DOF_LAYER_AWARE
    // Estimate how much of this tap is covered by the donor disk. Keep a
    // one-pixel edge ramp to avoid switching a whole tap on at the boundary.
    float coverage = saturate((sampleRadius - max(ringDistance - 1.0f, 0.5f)) * 0.5f);
#else
    float coverage = saturate((sampleRadius - ringDistance + 2.0f) * 0.25f);
#endif
    float radiusSquared = dot(tap, tap);
    float roundSpatial = saturate(1.15f - radiusSquared * 0.35f);
#if DOF_SOFT_SHAPE
    float softSpatial = exp2(-radiusSquared * 1.8f);
    float spatial = lerp(roundSpatial, softSpatial, saturate(RadiusData.z));
#else
    float spatial = roundSpatial;
#endif
#if DOF_LAYER_AWARE
    float weight = coverage * spatial;
    float3 color = tex2Dlod(SceneColor, float4(sampleUv, 0.0f, 0.0f)).rgb;
    colorSum += color * color * weight;
#else
    float weight = coverage * nearCoc * spatial;
    colorSum += tex2Dlod(PrefilterTexture, float4(sampleUv, 0.0f, 0.0f)).rgb * weight;
#endif
    nearWeightSum += weight;
    spatialWeightSum += spatial;
}

float4 Main(PixelInput input) : COLOR0 {
    float dilatedCoc = tex2Dlod(DilatedNearCoc, float4(input.uv, 0.0f, 0.0f)).r;
    if (dilatedCoc <= 0.001f || RadiusData.x <= 0.001f) {
        return 0.0f;
    }

    float centerNear = saturate(-tex2Dlod(FullCoc, float4(input.uv, 0.0f, 0.0f)).r);
    float3 centerColor = tex2Dlod(PrefilterTexture, float4(input.uv, 0.0f, 0.0f)).rgb;
    float centerRadius = RadiusData.x * max(dilatedCoc, centerNear);
#if DOF_LAYER_AWARE
    float centerCoverage = saturate((RadiusData.x * centerNear - 0.5f) * 0.5f);
    float centerWeight = centerCoverage * 1.5f;
#else
    float centerWeight = centerNear * 1.5f;
#endif
    float gatherMix = smoothstep(2.0f, 4.0f, centerRadius);
    float4 baseLayer = 0.0f;
    [branch]
    if (gatherMix < 1.0f) {
        baseLayer = GatherNearFootprint(input.uv);
    }
    [branch]
    if (centerRadius <= 2.0f) {
        return baseLayer;
    }
    float2 pixel = floor(input.uv * TargetData.xy);
#if DOF_SOFT_SHAPE
    float2 rotation = float2(1.0f, 0.0f);
#else
    float2 rotation = PixelRotation(pixel);
#endif
    float2 radiusUv = centerRadius * ScreenData.zw;

    float3 colorSum = centerColor * centerWeight;
    float nearWeightSum = centerWeight;
    float spatialWeightSum = 1.5f;
#define NEAR_TAP(x, y) AccumulateNear(input.uv, float2(x, y), rotation, \
    radiusUv, centerRadius, colorSum, nearWeightSum, spatialWeightSum)
    NEAR_TAP( 0.0000f,  0.3000f);
    NEAR_TAP( 0.2598f,  0.1500f);
    NEAR_TAP( 0.2598f, -0.1500f);
    NEAR_TAP( 0.0000f, -0.3000f);
    NEAR_TAP(-0.2598f, -0.1500f);
    NEAR_TAP(-0.2598f,  0.1500f);
    NEAR_TAP( 0.0000f,  0.6800f);
    NEAR_TAP( 0.5889f,  0.3400f);
    NEAR_TAP( 0.5889f, -0.3400f);
    NEAR_TAP( 0.0000f, -0.6800f);
    NEAR_TAP(-0.5889f, -0.3400f);
    NEAR_TAP(-0.5889f,  0.3400f);
#if DOF_TAP_COUNT >= 16
    NEAR_TAP( 0.5000f,  0.0000f);
    NEAR_TAP( 0.0000f,  0.5000f);
    NEAR_TAP(-0.5000f,  0.0000f);
    NEAR_TAP( 0.0000f, -0.5000f);
#endif
#if DOF_TAP_COUNT >= 24
    NEAR_TAP( 0.9239f,  0.3827f);
    NEAR_TAP( 0.3827f,  0.9239f);
    NEAR_TAP(-0.3827f,  0.9239f);
    NEAR_TAP(-0.9239f,  0.3827f);
    NEAR_TAP(-0.9239f, -0.3827f);
    NEAR_TAP(-0.3827f, -0.9239f);
    NEAR_TAP( 0.3827f, -0.9239f);
    NEAR_TAP( 0.9239f, -0.3827f);
#endif
#if DOF_TAP_COUNT >= 36
    NEAR_TAP( 0.8114f,  0.2174f);
    NEAR_TAP( 0.5940f,  0.5940f);
    NEAR_TAP( 0.2174f,  0.8114f);
    NEAR_TAP(-0.2174f,  0.8114f);
    NEAR_TAP(-0.5940f,  0.5940f);
    NEAR_TAP(-0.8114f,  0.2174f);
    NEAR_TAP(-0.8114f, -0.2174f);
    NEAR_TAP(-0.5940f, -0.5940f);
    NEAR_TAP(-0.2174f, -0.8114f);
    NEAR_TAP( 0.2174f, -0.8114f);
    NEAR_TAP( 0.5940f, -0.5940f);
    NEAR_TAP( 0.8114f, -0.2174f);
#endif
#if DOF_LAYER_AWARE
    // Divide both terms by the same kernel weight to retain premultiplication,
    // including when the foreground occupies only a small part of the disk.
    float4 layer = float4(colorSum, nearWeightSum) / spatialWeightSum;
    return lerp(baseLayer, layer, gatherMix);
#else
    if (nearWeightSum <= 0.0001f) {
        return baseLayer * (1.0f - gatherMix);
    }
    float coverage = saturate(nearWeightSum / max(spatialWeightSum, 0.0001f) * 2.8f);
    float3 color = colorSum / nearWeightSum;
    return lerp(baseLayer, float4(color * coverage, coverage), gatherMix);
#endif
}
