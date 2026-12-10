sampler2D CocTexture : register(s0);

float4 EffectData : register(c9);

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float ReadCoverage(float2 uv, float tileOffset) {
    float value = tex2Dlod(CocTexture, float4(uv, 0.0f, 0.0f)).r;
    // Use the closest possible pair of points in the two tiles. Expanding
    // independently on each axis gives a conservative square bound.
    float separation = max(tileOffset - 1.0f, 0.0f) * 8.0f;
    return value * step(separation, value * EffectData.z);
}

float4 Main(PixelInput input) : COLOR0 {
    float2 direction = EffectData.xy;
    float nearCoc = ReadCoverage(input.uv, 0.0f);
    float reach = EffectData.w;
    // D3D9 loop blocks have a bounded iteration count. The outer loop
    // keeps the same coverage on devices exposing very large render targets.
    [loop]
    for (float block = 1.0f; block <= reach; block += 128.0f) {
        [loop]
        for (float index = 0.0f; index < 128.0f; index += 1.0f) {
            float offset = block + index;
            if (offset > reach) {
                break;
            }
            float2 delta = direction * offset;
            nearCoc = max(nearCoc, ReadCoverage(input.uv + delta, offset));
            nearCoc = max(nearCoc, ReadCoverage(input.uv - delta, offset));
        }
    }
    return float4(nearCoc, 0.0f, 0.0f, 1.0f);
}
