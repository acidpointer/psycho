// Source-owned OMV shadow composition. Fog, alpha, and first person draw later.
#ifndef OMV_POINT_LIGHTS
#define OMV_POINT_LIGHTS 1
#endif
#ifndef OMV_POINT_ONLY
#define OMV_POINT_ONLY 0
#endif
#ifndef OMV_POINT_SUN_COMPETITION
#define OMV_POINT_SUN_COMPETITION 0
#endif

#if !OMV_FUSED_DIRECTIONAL
float4 ScreenData : register(c0);
float4 DepthLinearizeData : register(c1);
float4 ShadowControl : register(c23); // x reversed, y directional enabled, z darkness
float4 DepthControl : register(c26); // x endpoint epsilon
float4 ContactControl : register(c31); // x contact texture enabled
float4 PointControl : register(c32); // x point buffer enabled, y darkness
#if OMV_POINT_SUN_COMPETITION
float4 CameraFrustum : register(c2);
float4 ViewToWorld0 : register(c3);
float4 ViewToWorld1 : register(c4);
float4 ViewToWorld2 : register(c5);
float4 PointSunDirection : register(c6); // xyz world direction to sun, w daylight
float4 PointSunColor : register(c7); // rgb native directional-light color
#endif
#else
float4 ContactControl : register(c33); // x contact texture enabled
float4 PointControl : register(c34); // x point buffer enabled, y darkness
#endif

#if !OMV_FUSED_DIRECTIONAL
static const float ShadowDepthKeyRange = 250000.0f;
#endif

sampler2D SourceColor : register(s0);
#if !OMV_FUSED_DIRECTIONAL
sampler2D SceneDepth : register(s1);
sampler2D DirectionalVisibilityMap : register(s2);
sampler2D PointShadowBuffer : register(s3);
sampler2D ContactVisibility : register(s4);
sampler2D PointLightTotal : register(s6);
#else
// s1-s4 are scene depth, static atlas, and the two actor textures declared by
// the concatenated directional source.
sampler2D PointShadowBuffer : register(s5);
sampler2D PointLightTotal : register(s6);
sampler2D ContactVisibility : register(s7);
#endif

#ifndef OMV_SHADOW_PIXEL_INPUT
#define OMV_SHADOW_PIXEL_INPUT 1
struct PixelInput { float2 uv : TEXCOORD0; };
#endif

#if !OMV_FUSED_DIRECTIONAL
float LinearDepth(float rawDepth) {
#if OMV_POINT_ONLY
    return DepthLinearizeData.x / max(rawDepth * DepthLinearizeData.y + DepthLinearizeData.z, 0.001f);
#else
    if (ShadowControl.x > 0.5f)
        return DepthLinearizeData.x / max(rawDepth * DepthLinearizeData.y + DepthLinearizeData.z, 0.001f);
    return DepthLinearizeData.x / max(DepthLinearizeData.w - rawDepth * DepthLinearizeData.y, 0.001f);
#endif
}

bool HasGeometryDepth(float rawDepth) {
    return rawDepth > DepthControl.x && rawDepth < 1.0f - DepthControl.x;
}

#if OMV_POINT_SUN_COMPETITION
float3 ShadowReceiverWorldNormal(float2 uv, float depth);

float3 ReceiverSunEnergy(float2 uv, float viewDepth) {
    if (PointSunDirection.w <= 0.0f)
        return 0.0f;

    float sunFacing = saturate(dot(ShadowReceiverWorldNormal(uv, viewDepth), PointSunDirection.xyz));
    return max(PointSunColor.rgb, 0.0f) * PointSunDirection.w * sunFacing;
}
#endif
#endif

#if !OMV_FUSED_DIRECTIONAL
float ExactVisibility(sampler2D visibilityMap, float2 uv, float receiverDepth) {
    float2 sampleValue = tex2Dlod(visibilityMap, float4(uv, 0.0f, 0.0f)).rg;
    float sampleDepth = sampleValue.g * ShadowDepthKeyRange;
    float tolerance = max(2.0f, receiverDepth * 0.0025f);
    float accepted = sampleValue.g > 0.0f && abs(sampleDepth - receiverDepth) <= tolerance;
    return accepted > 0.0f ? sampleValue.r : 1.0f;
}
#endif

float2 ContactTap(float2 uv, float centerDepth, float weight) {
    float2 sampleValue = tex2Dlod(ContactVisibility, float4(uv, 0.0f, 0.0f)).rg;
    float sampleDepth = sampleValue.g * ShadowDepthKeyRange;
    float accepted = sampleValue.g > 0.0f &&
        abs(sampleDepth - centerDepth) <= max(2.0f, centerDepth * 0.0025f);
    return float2(sampleValue.r * weight * accepted, weight * accepted);
}

float ExactContactVisibility(float2 uv, float receiverDepth) {
    float2 center = tex2Dlod(ContactVisibility, float4(uv, 0.0f, 0.0f)).rg;
    float centerDepth = center.g * ShadowDepthKeyRange;
    float tolerance = max(2.0f, receiverDepth * 0.0025f);
    if (center.g <= 0.0f || abs(centerDepth - receiverDepth) > tolerance)
        return 1.0f;
    float2 sum = float2(center.r * 0.40f, 0.40f);
    sum += ContactTap(uv + float2(ScreenData.z, 0.0f), centerDepth, 0.15f);
    sum += ContactTap(uv - float2(ScreenData.z, 0.0f), centerDepth, 0.15f);
    sum += ContactTap(uv + float2(0.0f, ScreenData.w), centerDepth, 0.15f);
    sum += ContactTap(uv - float2(0.0f, ScreenData.w), centerDepth, 0.15f);
    return sum.x / max(sum.y, 0.0001f);
}

struct PointEnergy {
    float3 deficit;
    float3 total;
};

PointEnergy ExactPointValues(float2 uv, float receiverDepth) {
    float4 deficitValue = tex2Dlod(PointShadowBuffer, float4(uv, 0.0f, 0.0f));
    float4 totalValue = tex2Dlod(PointLightTotal, float4(uv, 0.0f, 0.0f));
    float sampleDepth = deficitValue.a / max(totalValue.a, 1.0f) * ShadowDepthKeyRange;
    float tolerance = max(2.0f, receiverDepth * 0.0025f);
    float accepted = totalValue.a > 0.0f && abs(sampleDepth - receiverDepth) <= tolerance;
    PointEnergy result;
    result.deficit = accepted > 0.0f ? deficitValue.rgb : 0.0f;
    result.total = accepted > 0.0f ? totalValue.rgb : 0.0f;
    return result;
}

// Resolve a one-pixel inner coverage band from the final, accumulated light
// field. A lit receiver stays lit. Rejected depth keys and empty light buffers
// contribute zero weight; colored lights retain the center's per-channel total.
PointEnergy FilterPointSilhouette(float2 uv, float depth) {
    PointEnergy center;
    center.deficit = 0.0f;
    center.total = 0.0f;
    float3 deficit = 0.0f;
    float3 total = 0.0f;
    float2 offset = 0.0f;
    float2 axis = float2(1.0f, 0.0f);
    [loop] for (int tap = 0; tap < 5; ++tap) {
        PointEnergy sample = ExactPointValues(uv + offset * ScreenData.zw, depth);
        if (tap == 0) {
            center = sample;
            if (!any(center.deficit > 0.0f)) return center;
            deficit = 3.0f * center.deficit;
            total = 3.0f * center.total;
        }
        deficit += sample.deficit;
        total += sample.total;
        offset = axis;
        axis = float2(-axis.y, axis.x);
    }
    center.deficit = min(center.deficit, center.total * (deficit / max(total, 0.00001f)));
    return center;
}

float4 Main(PixelInput input) : COLOR0 {
    float4 source = tex2Dlod(SourceColor, float4(input.uv, 0.0f, 0.0f));
#if OMV_FUSED_DIRECTIONAL
    float2 receiverUv = SnapDepthUv(input.uv);
#else
    float2 receiverUv = (clamp(floor(input.uv * ScreenData.xy), 0.0f, ScreenData.xy - 1.0f) + 0.5f) * ScreenData.zw;
#endif
    float rawDepth = tex2Dlod(SceneDepth, float4(receiverUv, 0.0f, 0.0f)).r;
    if (!HasGeometryDepth(rawDepth)) return source;

    float viewDepth = LinearDepth(rawDepth);
    if (!(viewDepth > 0.0f && viewDepth < DepthLinearizeData.w * 0.985f)) return source;

    float directional = 1.0f;
    if (ShadowControl.y > 0.5f) {
#if OMV_FUSED_DIRECTIONAL
        directional = DirectionalVisibilityAtReceiver(receiverUv, viewDepth);
#else
        directional = ExactVisibility(DirectionalVisibilityMap, input.uv, viewDepth);
#endif
        if (ContactControl.x > 0.5f)
            directional = min(
                directional,
                ExactContactVisibility(input.uv, viewDepth));
        directional = 1.0f - saturate(ShadowControl.z) * (1.0f - directional);
    }

#if OMV_POINT_LIGHTS
    PointEnergy pointEnergy = FilterPointSilhouette(receiverUv, viewDepth);
    float3 pointDeficit = max(pointEnergy.deficit, 0.0f);
    float3 pointTotal = max(pointEnergy.total, 0.0f);
#if OMV_POINT_ONLY
    // An accepted zero deficit is the exact identity, including source alpha
    // and HDR color. Avoid a second receiver normal and gamma round trip.
    if (!any(pointDeficit > 0.0f)) return source;
    // Total and deficit share one analytic attenuation scale. Only their
    // cube-proven occluded fraction is portable to Fallout's already-lit
    // framebuffer; subtracting the absolute estimate dims every selected
    // light and makes the darkness slider intensity-dependent.
    float3 validTotal = step(0.00001f, pointTotal);
#if OMV_POINT_SUN_COMPETITION
    float3 sunEnergy = ReceiverSunEnergy(receiverUv, viewDepth);
    // The fraction of source owned by a point light multiplied by that
    // light's occluded fraction reduces to deficit / (point + sun). This
    // preserves the exact night equation while preventing a Pip-Boy or muzzle
    // flash from attenuating unrelated direct sunlight.
    float3 occludedFraction = saturate(
        pointDeficit / max(pointTotal + sunEnergy, 0.00001f)) * validTotal;
#else
    float3 occludedFraction = saturate(pointDeficit / max(pointTotal, 0.00001f)) * validTotal;
#endif
    // A single over-white texture channel cannot exempt the whole surface.
    // Scale RGB together to fit one linear white and leave the excess intact.
    // Only energy above white in every channel gets the full lamp safeguard.
    float3 color = max(source.rgb, 0.0f);
    float peak = max(color.r, max(color.g, color.b));
    float common = min(color.r, min(color.g, color.b));
    float emitter = smoothstep(1.0f, 1.15f, pow(common, 2.2f));
    float surfaceShare = (1.0f - emitter) * pow(max(peak, 1.0f), -2.2f);
    float3 attenuation = saturate(1.0f - saturate(PointControl.y) * surfaceShare * occludedFraction);
    return float4(color * pow(attenuation, 1.0f / 2.2f), source.a);
#else
    float3 linearSource = pow(max(source.rgb, 0.0f), 2.2f);
    float emitter = smoothstep(1.0f, 1.15f, max(linearSource.r, max(linearSource.g, linearSource.b)));
    float3 ownedLocal = min(pointTotal, linearSource);
    pointDeficit = min(pointDeficit, ownedLocal) * saturate(PointControl.y);
    float3 shadowed = max(
        linearSource * directional + ownedLocal * (1.0f - directional) - pointDeficit,
        linearSource * directional);
    float3 finalLinear = lerp(shadowed, linearSource, emitter);
    return float4(pow(max(finalLinear, 0.0f), 1.0f / 2.2f), source.a);
#endif
#else
    // The directional-only attenuation is exactly one on fully lit pixels.
    // Keep the original source and bypass both power operations there.
    [branch]
    if (directional == 1.0f) return source;
    float maximumSource = max(source.r, max(source.g, source.b));
    float emitter = smoothstep(1.0f, 1.15f, pow(max(maximumSource, 0.0f), 2.2f));
    float attenuation = lerp(directional, 1.0f, emitter);
    return float4(source.rgb * pow(attenuation, 1.0f / 2.2f), source.a);
#endif
}
