sampler2D WorldColor : register(s0);
sampler2D SceneDepth : register(s1);
sampler2D ReducedDepth : register(s2);
sampler2D NearAtmosphere : register(s3);
sampler2D FarAtmosphere : register(s4);

float4 NightResponse : register(c0); // x exterior surface response
float4 ReducedTarget : register(c1);
float4 DepthData : register(c2);
float4 CameraFrustum : register(c3);
float4 ComposeData : register(c4);

static const float DepthEpsilon = 0.000001f;
static const float WeightEpsilon = 0.0001f;

struct PixelInput {
	float2 uv : TEXCOORD0;
};

struct GatheredAtmosphere {
	float3 scattering;
	float transmittance;
	float weight;
	float maxDepthSpan;
};

bool IsFiniteScalar(float value) {
	return value == value && abs(value) < 3.0e38f;
}

float LinearizeDepth(float rawDepth) {
	float nearZ = max(DepthData.x, 0.01f);
	float farZ = max(DepthData.y, nearZ + 1.0f);
	if (DepthData.z > 0.5f) {
		return (nearZ * farZ) / max(rawDepth * (farZ - nearZ) + nearZ, 0.001f);
	}
	return (nearZ * farZ) / max(farZ - rawDepth * (farZ - nearZ), 0.001f);
}

bool IsSky(float rawDepth) {
	return DepthData.z > 0.5f
		? rawDepth <= DepthEpsilon
		: rawDepth >= 1.0f - DepthEpsilon;
}

float RayDistance(float2 uv, float rawDepth) {
	if (IsSky(rawDepth)) {
		return DepthData.w;
	}
	float viewDepth = LinearizeDepth(rawDepth);
	float viewX = lerp(CameraFrustum.x, CameraFrustum.y, uv.x);
	float viewY = lerp(CameraFrustum.w, CameraFrustum.z, uv.y);
	return min(viewDepth * length(float3(viewX, viewY, 1.0f)), DepthData.w);
}

float4 DecodeDistance(float4 encoded, float logBound) {
	return exp2(saturate(encoded) * logBound) - 1.0f;
}

float3 DecodeExtendedSrgb(float3 color) {
	float3 low = color / 12.92f;
	float3 high = pow((max(color, 0.0f) + 0.055f) / 1.055f, 2.4f);
	return (color <= 0.04045f) ? low : high;
}

float3 EncodeExtendedSrgb(float3 color) {
	float3 low = color * 12.92f;
	float3 high = pow(abs(color), 1.0f / 2.4f) * 1.055f - 0.055f;
	return (color <= 0.0031308f) ? low : high;
}

void AccumulateTap(
	inout GatheredAtmosphere gathered,
	float2 reducedUv,
	float weight,
	bool mixed,
	float span,
	float offset
) {
	if (weight <= 0.0f) {
		return;
	}

	float4 atmosphere = tex2Dlod(NearAtmosphere, float4(reducedUv, 0.0f, 0.0f));
	// Equal encoded endpoints copy the near integration into the far layer.
	// Local lights also leave the far layer alone for this exact case.
	[branch]
	if (mixed) {
		float layerBlend = span > 0.0001f ? saturate(offset / span) : 0.0f;
		float4 farAtmosphere = tex2Dlod(FarAtmosphere, float4(reducedUv, 0.0f, 0.0f));
		atmosphere = lerp(atmosphere, farAtmosphere, layerBlend);
	}
	// The layer textures store FP16. The absolute sum of four finite
	// channels cannot overflow FP32 and propagates any nonfinite channel.
	if (!IsFiniteScalar(dot(abs(atmosphere), 1.0f))) {
		return;
	}
	gathered.scattering += max(atmosphere.rgb, 0.0f) * weight;
	gathered.transmittance += saturate(atmosphere.a) * weight;
	gathered.weight += weight;
	gathered.maxDepthSpan = max(gathered.maxDepthSpan, span);
}

GatheredAtmosphere GatherAtmosphere(float2 uv, float fullDistance, float baseTolerance) {
	float2 reducedPosition = uv * ReducedTarget.xy - 0.5f;
	float2 basePixel = floor(reducedPosition);
	float2 fraction = frac(reducedPosition);

	float inverseTolerance = rcp(max(baseTolerance, 1.0f));
	float logBound = log2(1.0f + max(DepthData.w, 1.0f));
	float2 uv00 = (basePixel + 0.5f) * ReducedTarget.zw;
	float2 uv10 = (basePixel + float2(1.5f, 0.5f)) * ReducedTarget.zw;
	float2 uv01 = (basePixel + float2(0.5f, 1.5f)) * ReducedTarget.zw;
	float2 uv11 = (basePixel + 1.5f) * ReducedTarget.zw;
	float2 d00 = tex2Dlod(ReducedDepth, float4(uv00, 0.0f, 0.0f)).rg;
	float2 d10 = tex2Dlod(ReducedDepth, float4(uv10, 0.0f, 0.0f)).rg;
	float2 d01 = tex2Dlod(ReducedDepth, float4(uv01, 0.0f, 0.0f)).rg;
	float2 d11 = tex2Dlod(ReducedDepth, float4(uv11, 0.0f, 0.0f)).rg;
	float4 nearKeys = float4(d00.x, d10.x, d01.x, d11.x);
	float4 farKeys = float4(d00.y, d10.y, d01.y, d11.y);
	bool4 mixed = nearKeys != farKeys;
	float4 nearest;
	[branch]
	if (all(nearKeys == nearKeys.x)) {
		nearest = exp2(saturate(nearKeys.x) * logBound) - 1.0f;
	} else {
		nearest = DecodeDistance(nearKeys, logBound);
	}
	float4 farthest = nearest;
	[branch]
	if (any(mixed)) {
		farthest = max(DecodeDistance(farKeys, logBound), nearest);
	}
	float4 span = farthest - nearest;
	float4 matched = clamp(fullDistance, nearest, farthest);
	float4 depthWeight = saturate(1.0f - abs(fullDistance - matched) * inverseTolerance);
	depthWeight *= depthWeight;
	float4 spatialWeight = float4(
		(1.0f - fraction.x) * (1.0f - fraction.y),
		fraction.x * (1.0f - fraction.y),
		(1.0f - fraction.x) * fraction.y,
		fraction.x * fraction.y
	);
	float4 weight = spatialWeight * depthWeight;
	float4 offset = matched - nearest;

	GatheredAtmosphere gathered;
	gathered.scattering = 0.0f;
	gathered.transmittance = 0.0f;
	gathered.weight = 0.0f;
	gathered.maxDepthSpan = 0.0f;
	AccumulateTap(gathered, uv00, weight.x, mixed.x, span.x, offset.x);
	AccumulateTap(gathered, uv10, weight.y, mixed.y, span.y, offset.y);
	AccumulateTap(gathered, uv01, weight.z, mixed.z, span.z, offset.z);
	AccumulateTap(gathered, uv11, weight.w, mixed.w, span.w, offset.w);
	return gathered;
}

// Shape existing surface tones before adding airlight. Native ambient RGB
// can already contain emission, so scaling the material accumulator would
// also darken light fixtures. Keep sky, black, and peaks at twice white or above intact.
float3 NightSurface(float3 color, float rawDepth) {
	// The sky mesh can sit 0.000100017 inside either depth endpoint.
	float geometry = saturate((min(rawDepth, 1.0f - rawDepth) - 0.000101f) * 10000.0f);
	float peak = max(color.r, max(color.g, color.b));
	float low = min(color.r, min(color.g, color.b));
	float shade = saturate(1.7f - 11.0f * peak);
	float highlight = saturate((dot(color, float3(0.2126f, 0.7152f, 0.0722f)) - 0.45f) * 3.0f);
	float gain = 0.2f * highlight * saturate(2.0f - peak) - 0.18f * shade;

	// A small warm bias only in near-neutral midtones. It fades out on
	// colored surfaces and leaves the hue of bright sources alone.
	float neutral = saturate(1.0f - 10.0f * (peak - low));
	float mid = saturate(16.0f * (peak - 0.09f)) * saturate(8.0f * (0.36f - peak));
	float3 balance = gain + (neutral * mid) * float3(0.065f, 0.0f, -0.07f);
	return color * (1.0f + NightResponse.x * geometry * balance);
}

float4 Main(PixelInput input) : COLOR0 {
	float4 source = tex2Dlod(WorldColor, float4(input.uv, 0.0f, 0.0f));
	float rawDepth = tex2Dlod(SceneDepth, float4(input.uv, 0.0f, 0.0f)).r;
	float fullDistance = RayDistance(input.uv, rawDepth);
	if (!IsFiniteScalar(fullDistance)) {
		return source;
	}

	float baseTolerance = max(
		ComposeData.y * max(ComposeData.x, 1.0f),
		fullDistance * ComposeData.z
	);
	GatheredAtmosphere gathered = GatherAtmosphere(input.uv, fullDistance, baseTolerance);
	bool accepted = gathered.weight > WeightEpsilon;
	if (ComposeData.w > 0.5f) {
		if (!accepted) {
			return float4(1.0f, 0.0f, 0.0f, source.a);
		}
		if (IsSky(rawDepth)) {
			return float4(0.0f, 0.35f, 1.0f, source.a);
		}
		float confidence = saturate(gathered.weight);
		float mixed = saturate(gathered.maxDepthSpan / max(baseTolerance * 4.0f, 1.0f));
		float3 acceptedColor = lerp(
			float3(1.0f, 0.55f, 0.0f),
			float3(0.0f, 1.0f, 0.15f),
			confidence * (1.0f - mixed)
		);
		return float4(acceptedColor, source.a);
	}
	// All four source channels come from FP16 storage. Their absolute sum
	// fits in FP32 and propagates any invalid channel.
	if (!accepted || !IsFiniteScalar(dot(abs(source), 1.0f))) {
		return source;
	}

	float reciprocalWeight = 1.0f / gathered.weight;
	float3 scattering = gathered.scattering * reciprocalWeight;
	float transmittance = saturate(gathered.transmittance * reciprocalWeight);
	float3 surface = source.rgb;
	[branch] if (NightResponse.x > 0.0f) {
		surface = NightSurface(surface, rawDepth);
	}
	float3 linearSource = DecodeExtendedSrgb(surface);
	float3 linearOutput = linearSource * transmittance + scattering;
	float3 encodedOutput = EncodeExtendedSrgb(linearOutput);
	// Finite FP16 source and layer values, bounded transmittance, and the
	// accepted weight denominator keep the transfer intermediates in FP32.
	if (!IsFiniteScalar(dot(abs(encodedOutput), 1.0f))) {
		return source;
	}
	return float4(encodedOutput, source.a);
}
