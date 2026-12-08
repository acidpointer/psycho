#ifndef OMV_WORLD_FIELD
sampler2D ReducedDepth : register(s0);

float4 ShaftTarget : register(c0);
float4 ReducedTarget : register(c1);
float4 DepthData : register(c2);

struct PixelInput {
	float2 uv : TEXCOORD0;
};

float DecodeDistance(float encoded) {
	float bound = max(DepthData.x, 1.0f);
	return exp2(saturate(encoded) * log2(1.0f + bound)) - 1.0f;
}

#endif

float Smooth01(float value) {
	value = saturate(value);
	return value * value * (3.0f - 2.0f * value);
}

float2 DepthInterval(float2 uv) {
	return tex2Dlod(ReducedDepth, float4(uv, 0.0f, 0.0f)).rg;
}

#ifdef OMV_WORLD_FIELD
float4 ProjectedMaskMain(PixelInput input)
#else
float4 Main(PixelInput input)
#endif
: COLOR0 {
	float2 offset = ReducedTarget.zw * 0.45f;
	float2 a = DepthInterval(input.uv + float2(-offset.x, -offset.y));
	float2 b = DepthInterval(input.uv + float2( offset.x, -offset.y));
	float2 c = DepthInterval(input.uv + float2(-offset.x,  offset.y));
	float2 d = DepthInterval(input.uv + float2( offset.x,  offset.y));
	#ifdef OMV_WORLD_FIELD
	float bound = max(DepthData.w, 1.0f);
	#else
	float bound = max(DepthData.x, 1.0f);
	#endif
	float start = bound * 0.965f;
	float width = max(bound * 0.030f, 1.0f);
	// Decoding and shaping are monotone. Find the conservative near
	// endpoint in encoded space, and keep all four far values for the mean.
	float nearest = min(min(a.x, b.x), min(c.x, d.x));
	float conservative = Smooth01((DecodeDistance(nearest) - start) / width);
	float confidence = (
		Smooth01((DecodeDistance(a.y) - start) / width)
		+ Smooth01((DecodeDistance(b.y) - start) / width)
		+ Smooth01((DecodeDistance(c.y) - start) / width)
		+ Smooth01((DecodeDistance(d.y) - start) / width)
	) * 0.25f;
	return float4(conservative, confidence, 0.0f, 1.0f);
}

#ifdef OMV_WORLD_FIELD
float4 Main(PixelInput input) : COLOR0 {
    if (WorldShadowControl.x > 0.5f) return WorldFieldMain(input);
    return ProjectedMaskMain(input);
}
#endif
