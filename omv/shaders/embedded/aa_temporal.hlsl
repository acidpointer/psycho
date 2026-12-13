// OMV world-only temporal AA. Projection jitter and resolve ownership are engine-side.

sampler2D CurrentColor : register(s0);
sampler2D SceneDepth : register(s1);
sampler2D HistoryColor : register(s2);
sampler2D HistoryDepthKey : register(s3);

float4 ScreenData : register(c0);
float4 CurrentFrustum : register(c1);
float4 CameraData : register(c2);
float4 Options0 : register(c3);
float4 RasterJitter : register(c4);
float4 TemporalRow0 : register(c5);
float4 TemporalRow1 : register(c6);
float4 TemporalRow2 : register(c7);
float4 PreviousFrustum : register(c8);
float4 PreviousDepth : register(c9);
float4 OutputFrustum : register(c10);

bool Inside(float2 uv) {
    return all(uv >= 0.0) && all(uv <= 1.0);
}

float2 CurrentViewRay(float2 uv) {
    float x = lerp(CurrentFrustum.x, CurrentFrustum.y, uv.x);
    float y = lerp(CurrentFrustum.w, CurrentFrustum.z, uv.y);
    return float2(x, y);
}

float2 ProjectPrevious(float3 position) {
    float2 view = position.xy / max(position.z, 0.001);
    return float2(
        (view.x - PreviousFrustum.x) / max(PreviousFrustum.y - PreviousFrustum.x, 0.001),
        (PreviousFrustum.w - view.y) / max(PreviousFrustum.w - PreviousFrustum.z, 0.001)
    );
}

float2 ProjectCurrentOutput(float2 view) {
    return float2(
        (view.x - OutputFrustum.x) / (OutputFrustum.y - OutputFrustum.x),
        (OutputFrustum.w - view.y) / (OutputFrustum.w - OutputFrustum.z)
    );
}

float DepthKey(float depth) {
    return saturate(log2(depth + 1.0) / max(log2(PreviousDepth.y + 1.0), 0.001));
}

#if OMV_TAA_MRT
float CurrentDepthKey(float linearDepth, bool geometry, bool sky) {
    if (sky) {
        return -1.0;
    }
    if (!geometry) {
        return 2.0;
    }
    return saturate(log2(linearDepth + 1.0) / max(log2(CameraData.y + 1.0), 0.001));
}
#endif

float HistoryDepthAgreement(float2 uv, float expectedKey) {
    // The color history is bilinear, so its whole contributing footprint must
    // be checked. The footprint is sampled once here and reused for both the
    // depth-value and layer decisions.
    float2 pixel = uv * ScreenData.xy - 0.5;
    float2 fraction = frac(pixel);
    float2 base = uv - fraction * ScreenData.zw;
    float4 keys = float4(
        tex2Dlod(HistoryDepthKey, float4(base, 0.0, 0.0)).r,
        tex2Dlod(HistoryDepthKey, float4(base + float2(ScreenData.z, 0.0), 0.0, 0.0)).r,
        tex2Dlod(HistoryDepthKey, float4(base + float2(0.0, ScreenData.w), 0.0, 0.0)).r,
        tex2Dlod(HistoryDepthKey, float4(base + ScreenData.zw, 0.0, 0.0)).r);
    float2 wx = float2(1.0 - fraction.x, fraction.x);
    float2 wy = float2(1.0 - fraction.y, fraction.y);
    float4 weights = wx.xyxy * wy.xxyy;
    // Keep the best match for slopes, but cap its confidence when nearer
    // history covers the newly visible surface. Allow one key tolerance for
    // slope variation and fade to zero over the next. Farther taps cannot
    // cancel a nearer occluder or veto the front edge's accumulated coverage.
    float4 cornerError = abs(keys - expectedKey);
    float error = min(min(cornerError.x, cornerError.y), min(cornerError.z, cornerError.w));
    float occlusion = dot(weights, max(expectedKey - keys, 0.0));
    float weight = saturate(min(1.0 - error * PreviousDepth.z, 2.0 - occlusion * PreviousDepth.z));
    // Sky (-1) and invalid (2) are at least one unit from geometry [0,1].
    // Reject any such contributor, even at a small fraction of a texel.
    float foreign = dot(step(1.0, cornerError), weights);
    return foreign > 0.0 ? 0.0 : weight * weight;
}

void Neighborhood(float2 uv, float3 center, out float3 low, out float3 high, out float3 mean, out float3 variance, out float3 radianceHigh) {
    // Gathered on the fixed output grid so the history clamp does not move with
    // the subpixel jitter. The center sample is the reconstructed current
    // radiance, so a tight clamp can never exclude the valid current sample.
    float2 t = ScreenData.zw;
    low = center;
    high = center;
    float3 sum = center;
    float3 sumSquared = center * center;
    float3 sampleColor = tex2Dlod(CurrentColor, float4(uv + float2(t.x, 0.0), 0.0, 0.0)).rgb;
    low = min(low, sampleColor); high = max(high, sampleColor); sum += sampleColor; sumSquared += sampleColor * sampleColor;
    sampleColor = tex2Dlod(CurrentColor, float4(uv - float2(t.x, 0.0), 0.0, 0.0)).rgb;
    low = min(low, sampleColor); high = max(high, sampleColor); sum += sampleColor; sumSquared += sampleColor * sampleColor;
    sampleColor = tex2Dlod(CurrentColor, float4(uv + float2(0.0, t.y), 0.0, 0.0)).rgb;
    low = min(low, sampleColor); high = max(high, sampleColor); sum += sampleColor; sumSquared += sampleColor * sampleColor;
    sampleColor = tex2Dlod(CurrentColor, float4(uv - float2(0.0, t.y), 0.0, 0.0)).rgb;
    low = min(low, sampleColor); high = max(high, sampleColor); sum += sampleColor; sumSquared += sampleColor * sampleColor;
    mean = sum * 0.2;
    variance = max(sumSquared * 0.2 - mean * mean, 0.0);
    radianceHigh = high;
}

#if OMV_TAA_MRT
struct TemporalOutput {
    float4 color : COLOR0;
    float4 depthKey : COLOR1;
};

TemporalOutput MakeOutput(float4 color, float depthKey) {
    TemporalOutput output;
    output.color = color;
    output.depthKey = float4(depthKey, 0.0, 0.0, 1.0);
    return output;
}

TemporalOutput Main(float2 uv : TEXCOORD0) {
#else
float4 Main(float2 uv : TEXCOORD0) : COLOR0 {
#endif
    // Reconstruct radiance onto the fixed output grid. Alpha remains the
    // exact engine-owned raster pixel, not filtered temporal metadata.
    float4 raster = tex2Dlod(CurrentColor, float4(uv, 0.0, 0.0));
    float2 rasterUv = uv - RasterJitter.xy;
    float4 current = float4(tex2Dlod(CurrentColor, float4(rasterUv, 0.0, 0.0)).rgb, raster.a);
    float2 depthUv;
    bool geometry;
    bool sky;
    bool reversed = CameraData.z > 0.5;
    float rawDepth = SampleTemporalDepth(SceneDepth, uv, RasterJitter.xy, ScreenData, reversed, depthUv, geometry, sky);
    float linearDepth = geometry ? LinearDepth(rawDepth, CameraData) : 1.0;
#if OMV_TAA_MRT
    float currentDepthKey = CurrentDepthKey(linearDepth, geometry, sky);
#endif
    if (CameraData.w < 0.5 || (!geometry && !sky)) {
#if OMV_TAA_MRT
        return MakeOutput(current, currentDepthKey);
#else
        return current;
#endif
    }

    float skyMask = sky ? 1.0 : 0.0;
    float2 ray = CurrentViewRay(depthUv);
    float3 position = float3(ray * linearDepth, linearDepth);
    float3 previousPosition = float3(
        dot(TemporalRow0.xyz, position) + TemporalRow0.w * (1.0 - skyMask),
        dot(TemporalRow1.xyz, position) + TemporalRow1.w * (1.0 - skyMask),
        dot(TemporalRow2.xyz, position) + TemporalRow2.w * (1.0 - skyMask)
    );
    // Motion is computed for one actual raster/depth point with jitter
    // cancelled at both projections, then applied on the output pixel grid.
    float2 motionUv = ProjectPrevious(previousPosition) - ProjectCurrentOutput(ray);
    float2 historyUv = uv + motionUv;
    float minimumPreviousZ = sky ? 0.001 : max(PreviousDepth.x, 0.001);
    if (previousPosition.z <= minimumPreviousZ || !Inside(historyUv)) {
#if OMV_TAA_MRT
        return MakeOutput(current, currentDepthKey);
#else
        return current;
#endif
    }

    float4 history = tex2Dlod(HistoryColor, float4(historyUv, 0.0, 0.0));
    float expectedKey = sky ? -1.0 : DepthKey(previousPosition.z);
    float depthWeight = HistoryDepthAgreement(historyUv, expectedKey);
    float3 low;
    float3 high;
    float3 mean;
    float3 variance;
    float3 radianceHigh;
    Neighborhood(uv, current.rgb, low, high, mean, variance, radianceHigh);
    // Variance clipping bounds the history to the local signal distribution.
    // Unlike a raw min/max box it still rejects true disocclusions while
    // admitting the many differently jittered samples a high-frequency far
    // surface needs to resolve, which is what stops the far-field crawl.
    float3 sigma = sqrt(variance);
    // TemporalAaConfig::from_config bounds this to [0.25, 2].
    float gamma = Options0.y;
    float3 clipLow = max(low, mean - gamma * sigma);
    float3 clipHigh = min(high, mean + gamma * sigma);
    // A tighter history box must never exclude the valid current sample.
    clipLow = min(clipLow, current.rgb);
    clipHigh = max(clipHigh, current.rgb);
    float3 clampedHistory = clamp(history.rgb, clipLow, clipHigh);
    // Motion-adaptive history length: a nearly static pixel pushes toward the
    // maximum retained history so high-frequency far detail keeps resolving,
    // while a moving pixel returns to the configured weight so a camera-only
    // reprojection cannot trail.
    float velocityPixels = length(motionUv * ScreenData.xy);
    float staticWeight = min(0.99, Options0.x + 0.09);
    float historyWeight = saturate(
        lerp(Options0.x, staticWeight, saturate(1.0 - velocityPixels * 0.05)) * depthWeight);
    // The four neighbors are centered on the raster sample. Replacing the
    // center in both terms of the five-tap residual leaves a 4/5 correction.
    // Sharpen only where both residuals agree, bounded by the weaker signal.
    float3 residual = current.rgb - mean;
    float3 detail = residual + 0.8 * (raster.rgb - current.rgb);
    detail = clamp(detail, min(residual, 0.0), max(residual, 0.0));
    float3 sharpened = clamp(current.rgb + detail * Options0.z, max(low, 0.0), radianceHigh);
    float3 resolved = lerp(sharpened, clampedHistory, historyWeight);

    float4 outputColor = float4(resolved, current.a);
#if OMV_TAA_MRT
    return MakeOutput(outputColor, currentDepthKey);
#else
    return outputColor;
#endif
}
