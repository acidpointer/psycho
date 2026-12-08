// World TAA depth selection shared by reprojection and both depth-key writers.

bool ValidDepth(float depth, bool reversed) {
    return reversed ? depth > 0.000001 && depth <= 1.0 : depth > 0.000001 && depth < 0.999999;
}

bool SkyDepth(float depth, bool reversed) {
    return reversed ? depth >= 0.0 && depth <= 0.000001 : depth >= 0.999999 && depth <= 1.0;
}

float LinearDepth(float depth, float4 camera) {
    float nearZ = max(camera.x, 0.01);
    float farZ = max(camera.y, nearZ + 1.0);
    if (camera.z > 0.5) {
        return nearZ * farZ / max(depth * (farZ - nearZ) + nearZ, 0.001);
    }
    return nearZ * farZ / max(farZ - depth * (farZ - nearZ), 0.001);
}

float SampleTemporalDepth(
    sampler2D sceneDepth, float2 outputUv, float2 jitterUv, float4 screen, bool reversed,
    out float2 sampleUv, out bool geometry
) {
    // Use the exact output texel center so an unjittered axis has zero
    // fractional weight even when the viewport dimensions are odd.
    float2 rasterPixel = floor(outputUv * screen.xy) + 0.5 - jitterUv * screen.xy;
    float2 center = floor(rasterPixel) + 0.5;
    sampleUv = clamp(center, 0.5, screen.xy - 0.5) * screen.zw;
    float depth = tex2Dlod(sceneDepth, float4(sampleUv, 0.0, 0.0)).r;
    geometry = ValidDepth(depth, reversed);
    [branch]
    if (geometry) {
        // The bilinear color footprint can straddle a silhouette as the
        // nearest raster sample changes sides. Track its front opaque sample
        // in both reprojection and the key. A zero offset repeats the center
        // on that axis, so zero-weight contributors cannot supply motion.
        float2 otherCenter = center + sign(rasterPixel - center);
        float2 other = clamp(otherCenter, 0.5, screen.xy - 0.5) * screen.zw;
        float3 neighbors = float3(
            tex2Dlod(sceneDepth, float4(other.x, sampleUv.y, 0.0, 0.0)).r,
            tex2Dlod(sceneDepth, float4(sampleUv.x, other.y, 0.0, 0.0)).r,
            tex2Dlod(sceneDepth, float4(other, 0.0, 0.0)).r);
        // Order both depth conventions toward the camera. A valid center
        // already wins against any sample beyond the far endpoint.
        float direction = reversed ? 1.0 : -1.0;
        float centerDepth = depth * direction;
        float3 ordered = neighbors * direction;
        bool3 valid = reversed ? neighbors <= 1.0 : neighbors > 0.000001;
        float3 candidates = valid ? ordered : centerDepth;
        float front = max(max(centerDepth, candidates.x), max(candidates.y, candidates.z));
        if (front > centerDepth) {
            sampleUv = front == ordered.x ? float2(other.x, sampleUv.y)
                : front == ordered.y ? float2(sampleUv.x, other.y)
                : other;
            depth = front * direction;
        }
    }
    return depth;
}
