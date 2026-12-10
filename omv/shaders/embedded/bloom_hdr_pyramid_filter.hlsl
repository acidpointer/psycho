// Both inputs are clamp/linear at mip zero. c0 is the coarse source extent
// and inverse extent, c9 carries the output extent, tent spacing, and mixing.
sampler2D Coarse : register(s0);
sampler2D Fine : register(s4);
float4 SourceData : register(c0);
float4 FilterData : register(c9);

float3 ReadCoarse(float2 uv) {
    return tex2Dlod(Coarse, float4(uv, 0.0f, 0.0f)).rgb;
}

float4 Main(float2 uv : TEXCOORD0) : COLOR0 {
    [branch] if (FilterData.w < 0.0f) {
        // At this phase a bilinear sample covers a full 2x2 source cell.
        // The last odd row or column instead samples its last texel center.
        float2 center = min(2.0f * floor(uv * FilterData.xy) + 1.0f, SourceData.xy - 0.5f);
        return float4(ReadCoarse(center * SourceData.zw), 1.0f);
    }

    // Linear interpolation between the four offset taps gives a symmetric
    // tent at half-texel spacing and broadens continuously with the radius.
    float2 offset = FilterData.z * SourceData.zw;
    float3 tent = 0.25f * (
        ReadCoarse(uv + offset) + ReadCoarse(uv - offset) +
        ReadCoarse(uv + float2(offset.x, -offset.y)) +
        ReadCoarse(uv + float2(-offset.x, offset.y)));
    float3 fine = tex2Dlod(Fine, float4(uv, 0.0f, 0.0f)).rgb;
    return float4(lerp(fine, tent, FilterData.w), 1.0f);
}
