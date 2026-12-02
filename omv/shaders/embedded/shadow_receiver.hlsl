// Shared depth-derived receiver normal for point lighting and sun competition.
// Inputs belong to the exact full-resolution depth publication. Missing depth
// or a degenerate supporting triangle returns zero rather than invented light.
#ifndef OMV_SHADOW_RECEIVER_NORMAL
#define OMV_SHADOW_RECEIVER_NORMAL 1

float ShadowSupportDepth(float2 uv) {
    return tex2Dlod(SceneDepth, float4(uv, 0.0f, 0.0f)).r;
}

float3 ShadowReceiverWorldNormal(float2 uv, float depth) {
    float2 texel = floor(uv * ScreenData.xy);
    float2 centerUv = (texel + 0.5f) * ScreenData.zw;
    float2 lo = (max(texel - 1.0f, 0.0f) + 0.5f) * ScreenData.zw;
    float2 hi = (min(texel + 1.0f, ScreenData.xy - 1.0f) + 0.5f) * ScreenData.zw;
    // Process the four support depths in the same vector. Clamped border
    // samples and invalid neighbors have zero displacement and cannot win.
    float4 raw = float4(
        ShadowSupportDepth(float2(lo.x, centerUv.y)),
        ShadowSupportDepth(float2(hi.x, centerUv.y)),
        ShadowSupportDepth(float2(centerUv.x, lo.y)),
        ShadowSupportDepth(float2(centerUv.x, hi.y)));
    float4 z = DepthLinearizeData.x / max(raw * DepthLinearizeData.y + DepthLinearizeData.z, 0.001f);
    bool4 validDepth = (raw > 1.0f / 65536.0f) && (raw < 1.0f - 1.0f / 65536.0f)
        && (z > 0.0f) && (z < DepthLinearizeData.w);
    float2 center = (centerUv * CameraFrustum.xy + CameraFrustum.zw) * depth;
    float4 x = (float4(lo.x, hi.x, centerUv.x, centerUv.x) * CameraFrustum.x + CameraFrustum.z) * z - center.x;
    float4 y = (float4(centerUv.y, centerUv.y, lo.y, hi.y) * CameraFrustum.y + CameraFrustum.w) * z - center.y;
    z -= depth;
    float4 lengths = validDepth ? x * x + y * y + z * z : 0.0f;
    float3 dx = lengths.x > 0.0f && (lengths.y == 0.0f || lengths.x < lengths.y)
        ? -float3(x.x, y.x, z.x) : (lengths.y > 0.0f ? float3(x.y, y.y, z.y) : 0.0f);
    float3 dy = lengths.z > 0.0f && (lengths.w == 0.0f || lengths.z < lengths.w)
        ? -float3(x.z, y.z, z.z) : (lengths.w > 0.0f ? float3(x.w, y.w, z.w) : 0.0f);
    float3 viewNormal = cross(dx, dy);
    float4 normalVector = float4(viewNormal, 0.0f);
    float3 worldNormal = float3(dot(ViewToWorld0, normalVector), dot(ViewToWorld1, normalVector), dot(ViewToWorld2, normalVector));
    float squareLength = dot(worldNormal, worldNormal);
    bool valid = squareLength > 0.0f && squareLength < 3.402823466e+38f;
    return valid ? worldNormal * rsqrt(valid ? squareLength : 1.0f) : 0.0f;
}

#endif
