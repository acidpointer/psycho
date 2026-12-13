sampler2D ShaftMask : register(s0);

#ifndef ATMOSPHERE_SHAFT_SAMPLE_COUNT
#define ATMOSPHERE_SHAFT_SAMPLE_COUNT 40
#endif

float4 ShaftTarget : register(c0);
float4 SunProjection : register(c1);

struct PixelInput {
	float2 uv : TEXCOORD0;
};

float StableOffset(float2 uv) {
	float2 pixel = floor(uv * ShaftTarget.xy);
	return frac(52.9829189f * frac(dot(pixel, float2(0.06711056f, 0.00583715f))));
}

// Depth is known only inside the viewport. An offscreen sun keeps its
// projected direction while the march ends at the viewport boundary, so every
// sample reads visible depth. An onscreen sun yields a unit scale and the
// unchanged step. Offscreen geometry stays unknown, never opaque.
float CoveredScale(float2 uv, float2 delta) {
	// Per axis, the exit parameter toward the boundary the ray faces is the
	// positive one of (1 - uv) / delta and -uv / delta. The clamp keeps a zero
	// component finite; its parameter then exceeds one and never binds.
	float2 inverse = clamp(1.0f / delta, -1000000.0f, 1000000.0f);
	float2 exit = max((1.0f - uv) * inverse, -uv * inverse);
	return min(1.0f, min(exit.x, exit.y));
}

float4 Main(PixelInput input) : COLOR0 {
	float influence = saturate(SunProjection.z * SunProjection.w);
	if (influence <= 0.0f) {
		return float4(1.0f, 1.0f, 0.0f, 1.0f);
	}

	float2 delta = SunProjection.xy - input.uv;
	float2 stepUv = delta * CoveredScale(input.uv, delta) / ATMOSPHERE_SHAFT_SAMPLE_COUNT;
	// Sample within each segment, including the final segment before the sun.
	// Adding a full step before a positive jitter overshoots the endpoint.
	float2 sampleUv = input.uv + stepUv * (StableOffset(input.uv) - 1.0f);
	float blockage = 0.0f;
	float confidence = 0.0f;
	float weight = 1.0f;
	float weightSum = 0.0f;
	[loop]
	for (int index = 0; index < ATMOSPHERE_SHAFT_SAMPLE_COUNT; ++index) {
		sampleUv += stepUv;
		float2 insideMin = step(0.0f, sampleUv);
		float2 insideMax = step(sampleUv, 1.0f);
		float inside = insideMin.x * insideMin.y * insideMax.x * insideMax.y;
		float2 mask = tex2Dlod(ShaftMask, float4(saturate(sampleUv), 0.0f, 0.0f)).rg;
		float pathOpen = lerp(mask.x, mask.y, 0.18f) * inside;
		blockage += (1.0f - pathOpen) * inside * weight;
		confidence += mask.y * inside * weight;
		weightSum += inside * weight;
		weight *= 0.985f;
	}
	float inverseWeight = 1.0f / max(weightSum, 0.0001f);
	float blockedFraction = saturate(blockage * inverseWeight);
	// Retain the accepted thin-occluder contrast curve. Strength blends this
	// screen-space estimate with neutral visibility; moving strength inside
	// the exponential removed that neutral component and crushed world rays.
	float field = lerp(1.0f, exp(-12.0f * blockedFraction), influence);
	float fieldConfidence = saturate(confidence * inverseWeight);
	return float4(field, fieldConfidence, 0.0f, 1.0f);
}
