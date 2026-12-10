sampler2D SceneColor : register(s0);
sampler2D FarTexture : register(s1);
sampler2D NearTexture : register(s2);
sampler2D FullCoc : register(s3);
sampler2D NearMask : register(s4);

float4 ScreenData : register(c0);
float4 FrameData : register(c1);
float4 CameraData : register(c2);
float4 FocusTiming : register(c4);
float4 StrengthData : register(c5);
float4 RadiusData : register(c6);
float4 EffectData : register(c9);

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float3 ToLinear(float3 color) {
    return color * color;
}

float3 ToSrgb(float3 color) {
    // The target format owns the representable range. Retain highlight
    // headroom when the native scene is carried in a floating target.
    return sqrt(max(color, 0.0f));
}

void AccumulateFar(
    float2 uv,
    float2 receiverUv,
    float targetCoc,
    float bilinearWeight,
    float minimumCoc,
    inout float4 valueSum,
    inout float weightSum
) {
    float4 sampleValue = tex2Dlod(FarTexture, float4(uv, 0.0f, 0.0f));
    float difference = sampleValue.a - targetCoc;
    float compatibility = saturate(1.0f - abs(difference) * 3.0f);
    // Keep the same nearer-to-farther coverage rule used by the gather.
    // Use the tap position so repeated border texels cannot extend the disk.
    float2 offset = (uv - receiverUv) * ScreenData.xy;
    float radius = sampleValue.a * RadiusData.y;
    float extent = radius + 1.0f;
    float reach = saturate(min(radius, extent * extent - dot(offset, offset)));
    compatibility = max(compatibility, difference < 0.0f ? reach : 0.0f);
    compatibility *= compatibility;
    float weight = bilinearWeight * compatibility * step(minimumCoc, sampleValue.a);
    valueSum += sampleValue * weight;
    weightSum += weight;
}

float4 UpsampleFar(float2 uv, float targetCoc, bool exact, float3 fallback) {
    float2 receiverUv = uv;
    float2 texel = EffectData.xy;
    float minimumCoc = exact ? 0.0001f : -1.0f;
#if DOF_HIGH_QUALITY_UPSAMPLE
    float2 low = 1.0f;
    float2 high = 1.0f;
    float2 middle = 2.0f;
    if (exact) {
        // Use exact point donors with quadratic reconstruction weights. As
        // the output UV crosses a half-resolution cell, the departing tap's
        // weight reaches zero and the overlapping taps retain their weights.
        float2 pixel = uv * EffectData.zw;
        float2 cell = floor(pixel);
        float2 phase = pixel - cell;
        float2 remaining = 1.0f - phase;
        low = 2.0f * remaining * remaining;
        high = 2.0f * phase * phase;
        middle = 4.0f - low - high;
        uv = (cell + 0.5f) * texel;
    }
    float4 valueSum = 0.0f;
    float weightSum = 0.0f;
    AccumulateFar(uv, receiverUv, targetCoc, middle.x * middle.y, minimumCoc, valueSum, weightSum);
    AccumulateFar(uv + float2( texel.x, 0.0f), receiverUv, targetCoc, high.x * middle.y, minimumCoc, valueSum, weightSum);
    AccumulateFar(uv + float2(-texel.x, 0.0f), receiverUv, targetCoc, low.x * middle.y, minimumCoc, valueSum, weightSum);
    AccumulateFar(uv + float2(0.0f,  texel.y), receiverUv, targetCoc, middle.x * high.y, minimumCoc, valueSum, weightSum);
    AccumulateFar(uv + float2(0.0f, -texel.y), receiverUv, targetCoc, middle.x * low.y, minimumCoc, valueSum, weightSum);
    AccumulateFar(uv + float2( texel.x,  texel.y), receiverUv, targetCoc, high.x * high.y, minimumCoc, valueSum, weightSum);
    AccumulateFar(uv + float2(-texel.x,  texel.y), receiverUv, targetCoc, low.x * high.y, minimumCoc, valueSum, weightSum);
    AccumulateFar(uv + float2( texel.x, -texel.y), receiverUv, targetCoc, high.x * low.y, minimumCoc, valueSum, weightSum);
    AccumulateFar(uv + float2(-texel.x, -texel.y), receiverUv, targetCoc, low.x * low.y, minimumCoc, valueSum, weightSum);
#else
    float2 pixel = uv / texel - 0.5f;
    float2 basePixel = floor(pixel);
    float2 blend = saturate(pixel - basePixel);
    float2 uv00 = (basePixel + float2(0.5f, 0.5f)) * texel;
    float2 uv10 = (basePixel + float2(1.5f, 0.5f)) * texel;
    float2 uv01 = (basePixel + float2(0.5f, 1.5f)) * texel;
    float2 uv11 = (basePixel + float2(1.5f, 1.5f)) * texel;
    float4 valueSum = 0.0f;
    float weightSum = 0.0f;
    AccumulateFar(uv00, receiverUv, targetCoc, (1.0f - blend.x) * (1.0f - blend.y), minimumCoc, valueSum, weightSum);
    AccumulateFar(uv10, receiverUv, targetCoc, blend.x * (1.0f - blend.y), minimumCoc, valueSum, weightSum);
    AccumulateFar(uv01, receiverUv, targetCoc, (1.0f - blend.x) * blend.y, minimumCoc, valueSum, weightSum);
    AccumulateFar(uv11, receiverUv, targetCoc, blend.x * blend.y, minimumCoc, valueSum, weightSum);
#endif
    if (weightSum <= 0.0001f) {
        if (exact) {
            return float4(fallback, 0.0f);
        }
        return float4(tex2Dlod(FarTexture, float4(uv, 0.0f, 0.0f)).rgb, 1.0f);
    }
#if DOF_HIGH_QUALITY_UPSAMPLE
    float confidence = saturate(weightSum * (1.0f / 16.0f));
#else
    float confidence = saturate(weightSum);
#endif
    return float4(valueSum.rgb / weightSum, exact ? confidence : 1.0f);
}

float4 EstimateBackground(float2 uv, float radius) {
    float2 extent = round(radius) * ScreenData.zw;
    float2 axis = float2(extent.x, 0.0f);
    float4 sum = 0.0f;
    // This branch is used only where coarse reconstruction loses donors or
    // under a partially covered foreground silhouette. At most four source
    // texels can contribute, and the protected viewmodel cannot be a donor.
    [loop]
    for (int tap = 0; tap < 4; ++tap) {
        float2 sampleUv = uv + axis;
        float2 source = tex2Dlod(FullCoc, float4(sampleUv, 0.0f, 0.0f)).rg;
        float valid = source.g >= 0.0f && source.r >= 0.0f ? 1.0f : 0.0f;
        float3 color = tex2Dlod(SceneColor, float4(sampleUv, 0.0f, 0.0f)).rgb;
        sum += float4(ToLinear(color), 1.0f) * valid;
        axis = float2(-axis.y * ScreenData.y * ScreenData.z, axis.x * ScreenData.x * ScreenData.w);
    }
    return float4(sum.rgb / max(sum.a, 1.0f), sum.a * 0.25f);
}

float4 UpsampleNear(float2 uv) {
    float2 texel = EffectData.xy;
#if DOF_HIGH_QUALITY_UPSAMPLE
    // Collapse the exact separable [1 2 1]^2/16 kernel into two linear reads
    // per axis. The offsets account for the full-to-half-resolution subpixel
    // phase; fixed half-texel offsets would change weights on alternating
    // full-resolution pixels.
    float2 pixel = uv / texel - 0.5f;
    float2 basePixel = floor(pixel);
    float2 phase = saturate(pixel - basePixel);
    float2 lowWeight = 0.75f - phase * 0.5f;
    float2 highWeight = 0.25f + phase * 0.5f;
    float2 lowBlend = (0.5f - phase * 0.25f) / lowWeight;
    float2 highBlend = (phase * 0.25f) / highWeight;
    float2 lowUv = (basePixel - 0.5f + lowBlend) * texel;
    float2 highUv = (basePixel + 1.5f + highBlend) * texel;

    float4 value = tex2Dlod(NearTexture, float4(lowUv, 0.0f, 0.0f))
        * lowWeight.x * lowWeight.y;
    value += tex2Dlod(NearTexture, float4(float2(highUv.x, lowUv.y), 0.0f, 0.0f))
        * highWeight.x * lowWeight.y;
    value += tex2Dlod(NearTexture, float4(float2(lowUv.x, highUv.y), 0.0f, 0.0f))
        * lowWeight.x * highWeight.y;
    value += tex2Dlod(NearTexture, float4(highUv, 0.0f, 0.0f))
        * highWeight.x * highWeight.y;
    return value;
#else
    float2 pixel = uv / texel - 0.5f;
    float2 basePixel = floor(pixel);
    float2 blend = saturate(pixel - basePixel);
    float2 uv00 = (basePixel + float2(0.5f, 0.5f)) * texel;
    float2 uv10 = (basePixel + float2(1.5f, 0.5f)) * texel;
    float2 uv01 = (basePixel + float2(0.5f, 1.5f)) * texel;
    float2 uv11 = (basePixel + float2(1.5f, 1.5f)) * texel;
    float4 value = tex2Dlod(NearTexture, float4(uv00, 0.0f, 0.0f))
        * (1.0f - blend.x) * (1.0f - blend.y);
    value += tex2Dlod(NearTexture, float4(uv10, 0.0f, 0.0f))
        * blend.x * (1.0f - blend.y);
    value += tex2Dlod(NearTexture, float4(uv01, 0.0f, 0.0f))
        * (1.0f - blend.x) * blend.y;
    value += tex2Dlod(NearTexture, float4(uv11, 0.0f, 0.0f))
        * blend.x * blend.y;
    return value;
#endif
}

float4 Main(PixelInput input) : COLOR0 {
    float4 scene = tex2Dlod(SceneColor, float4(input.uv, 0.0f, 0.0f));
    float2 blur = tex2Dlod(FullCoc, float4(input.uv, 0.0f, 0.0f)).rg;
    if (blur.g < 0.0f) {
        // A zero radius alone still lets the dilated near layer cover the sights.
        return scene;
    }
    float coc = blur.r;
    bool manual = FocusTiming.w > 0.5f;
    float farMix = blur.g * FrameData.z;
    float3 color = ToLinear(scene.rgb);
    float4 farValue = float4(color, 0.0f);
    if (farMix > 0.001f && RadiusData.y > 0.001f) {
        farValue = UpsampleFar(input.uv, coc, FrameData.x > 0.5f, color);
    }

    float4 nearLayer = 0.0f;
    if (RadiusData.x > 0.001f && StrengthData.x > 0.001f) {
        float originalNear = saturate(-coc);
        float expandedNear = tex2Dlod(NearMask, float4(input.uv, 0.0f, 0.0f)).r;
        float nearAuthority = saturate(max(originalNear, expandedNear));
        float nearRadius = nearAuthority * CameraData.z;
        float nearMix = manual ? nearAuthority
            : lerp(nearAuthority, 1.0f, smoothstep(2.0f, 8.0f, nearRadius));
        nearMix *= FrameData.z;
        if (nearMix > 0.001f) {
            nearLayer = UpsampleNear(input.uv) * nearMix;
        }
    }
    bool farHole = farMix > 0.001f && RadiusData.y > 0.001f && farValue.a < 0.25f;
    bool nearEdge = !manual && coc < 0.0f && nearLayer.a > 0.001f && nearLayer.a < 0.999f;
    [branch]
    if (farHole || nearEdge) {
        float radius = nearEdge ? max(1.0f, -coc * RadiusData.x) : clamp(coc * RadiusData.y, 1.0f, 2.0f);
        float4 estimate = EstimateBackground(input.uv, radius);
        if (nearEdge) {
            color = lerp(color, estimate.rgb, estimate.a);
        } else {
            float localMix = estimate.a * (1.0f - smoothstep(0.0f, 0.25f, farValue.a));
            farValue.rgb = lerp(farValue.rgb, estimate.rgb, localMix);
            farValue.a = max(farValue.a, localMix);
        }
    }
    if (farValue.a <= 0.0f && nearLayer.a <= 0.0f) {
        return scene;
    }
    color = lerp(color, farValue.rgb, farMix * smoothstep(0.0f, 0.25f, farValue.a));
    color = nearLayer.rgb + color * (1.0f - saturate(nearLayer.a));
    return float4(ToSrgb(color), scene.a);
}
