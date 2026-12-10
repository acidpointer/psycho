sampler2D SceneColor : register(s0);
sampler2D SceneDepth : register(s1);
sampler2D FirstPersonDepth : register(s2);
sampler2D ShaftLight : register(s4);

float4 ScreenData : register(c0);
float4 FrameData : register(c1);
float4 CameraData : register(c2);
float4 OptionData0 : register(c3);
float4 OptionData1 : register(c4);
float4 OptionData2 : register(c5);
float4 EnvironmentData : register(c6);
float4 OptionData3 : register(c7);
float4 SunData : register(c8);
float4 EffectData : register(c9);
float4 NativeSunData : register(c10);
float4 DepthData : register(c11);
float4 WorldDepthUv : register(c12);
float4 FirstPersonDepthUv : register(c13);
float4 AtmosphereData : register(c15);

static const float DepthEndpointEpsilon = 0.000001f;

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float Smooth01(float value) {
    value = saturate(value);
    return value * value * (3.0f - 2.0f * value);
}

bool UseReversedDepth() {
	return DepthData.x >= 0.0f ? DepthData.x > 0.5f : OptionData2.z > 0.5f;
}

bool DebugMask() {
    return OptionData2.w > 0.5f;
}

bool IsInsideScreen(float2 uv) {
    return uv.x >= 0.0f && uv.y >= 0.0f && uv.x <= 1.0f && uv.y <= 1.0f;
}

float HardwareDepth(float2 uv) {
    return tex2Dlod(SceneDepth, float4(uv * WorldDepthUv.xy + WorldDepthUv.zw, 0.0f, 0.0f)).r;
}

float FirstPersonHardwareDepth(float2 uv) {
    return tex2Dlod(FirstPersonDepth, float4(uv * FirstPersonDepthUv.xy + FirstPersonDepthUv.zw, 0.0f, 0.0f)).r;
}

float ScreenDistance(float2 a, float2 b) {
    float aspect = max(CameraData.z, 0.1f);
    return length((a - b) * float2(aspect, 1.0f));
}

float LinearDepth(float depth) {
    float nearZ = max(CameraData.x, 0.01f);
    float farZ = max(CameraData.y, nearZ + 1.0f);
    if (UseReversedDepth()) {
        return (nearZ * farZ) / max(depth * (farZ - nearZ) + nearZ, 0.001f);
    }

    return (nearZ * farZ) / max(farZ - depth * (farZ - nearZ), 0.001f);
}

float SkyMask(float2 uv) {
    if (!IsInsideScreen(uv) || FrameData.w < 0.5f) {
        return 0.0f;
    }

    float rawDepth = HardwareDepth(uv);
    float linearDepth = LinearDepth(rawDepth);
    float farZ = max(CameraData.y, 2.0f);

    if (UseReversedDepth()) {
        float endpointSky = 1.0f - Smooth01(rawDepth / 0.000080f);
        float farSky = Smooth01((linearDepth - farZ * 0.985f) / max(farZ * 0.015f, 1.0f));
        return saturate(max(endpointSky, farSky));
    }

    float endpointSky = Smooth01((rawDepth - 0.999920f) / 0.000080f);
    float farSky = Smooth01((linearDepth - farZ * 0.985f) / max(farZ * 0.015f, 1.0f));
    return saturate(max(endpointSky, farSky));
}

float FirstPersonMask(float2 uv) {
    if (!IsInsideScreen(uv) || DepthData.w < 0.5f) {
        return 0.0f;
    }

    float depth = FirstPersonHardwareDepth(uv);
    return depth > DepthEndpointEpsilon && depth < (1.0f - DepthEndpointEpsilon) ? 1.0f : 0.0f;
}

float FirstPersonBlock(float2 uv) {
    float requested = saturate(OptionData2.x);
    if (requested <= 0.0f || DepthData.z < 0.5f) {
        return 0.0f;
    }
    if (DepthData.w < 0.5f) {
        return 1.0f;
    }
    // Protect only rasterized first-person pixels. Expanding this mask creates
    // an unshadowed background ring around the weapon and hands.
    float mask = FirstPersonMask(uv);
    return mask * requested;
}

float FogAlpha(float linearDepth) {
    if (EnvironmentData.w < 0.5f) {
        return 0.0f;
    }

    float fogStart = EnvironmentData.x;
    float fogEnd = EnvironmentData.y;
    if (fogEnd <= fogStart || fogEnd <= 0.0f) {
        return 0.0f;
    }

    float fogPower = max(EnvironmentData.z, 0.001f);
    float fogT = saturate((linearDepth - fogStart) / max(fogEnd - fogStart, 0.001f));
    return max(pow(fogT, fogPower), Smooth01(fogT));
}

float ReceiverMask(float2 uv) {
    if (FirstPersonBlock(uv) > 0.0f) {
        return 0.0f;
    }

    float sky = SkyMask(uv);
    if (sky > 0.0f) {
        return sky;
    }

    float linearDepth = LinearDepth(HardwareDepth(uv));
    return saturate(FogAlpha(linearDepth) * 0.16f);
}

float SunScreenFade(float2 sunUv) {
    return saturate(SunData.w);
}

float DistanceShape(float screenDistance) {
    float range = max(OptionData2.y, 0.08f);
    // The radial integral already dilutes a silhouette over its path length.
    // Keep its projected wedge visible across the receiver footprint, then
    // fade smoothly at the same exact radius used by CPU draw admission.
    // Starting that fade near the emitter erased the long reference rays.
    // Smooth01 clamps the nonnegative cubed coordinate at the outer radius.
    float distance = screenDistance / range;
    return 1.0f - Smooth01(distance * distance * distance);
}

float ExposureCurve(float amount) {
    amount = max(amount, 0.0f);
    return amount / (1.0f + amount * 1.25f);
}

float4 Main(PixelInput input) : COLOR0 {
    float4 color = tex2D(SceneColor, input.uv);
    if (SunData.z <= 0.5f || OptionData0.x <= 0.0f || OptionData0.y <= 0.0f || OptionData1.x <= 0.0f) {
        return color;
    }

    float visibility = SunScreenFade(SunData.xy);
    float receiver = ReceiverMask(input.uv);
    float shaft = tex2Dlod(ShaftLight, float4(input.uv, 0.0f, 0.0f)).r;
    float screenDistance = ScreenDistance(input.uv, SunData.xy);
    float distanceShape = DistanceShape(screenDistance);

    if (DebugMask()) {
        return float4(visibility, receiver, shaft, 1.0f);
    }

    float force = clamp(OptionData1.x, 0.0f, 4.0f);
    // The world publisher supplies opacity (1 - T), not transmittance.
	float mediumGain = lerp(1.0f, saturate(AtmosphereData.x) * max(OptionData3.z, 0.0f),
        saturate(AtmosphereData.y));
	float rawAmount = shaft * visibility * receiver * distanceShape * mediumGain;
    // The early admission above already rejects nonpositive intensity.
	rawAmount *= OptionData0.x * max(OptionData0.y, 0.0f) * force * 4.7f;
	float shaftAmount = min(ExposureCurve(rawAmount), 0.46f);

	// UE3-style screen-space occlusion modulates the already-composited sky
	// and fog receivers. This is not isolated physical in-scattering: the
	// volumetric integrator owns that separate path. ReceiverMask admits sky
	// and a bounded fog fraction on surfaces, excluding first-person geometry.
	// Occlusion preserves hue and alpha without adding light or clamping HDR.
	float3 composed = color.rgb * (1.0f - shaftAmount);

	return float4(composed, color.a);
}
