sampler2D FullCoc : register(s0);
sampler2D ExpandedTileMask : register(s1);
float4 ScreenData : register(c0);
float4 TileData : register(c9);

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float NearCoc(float2 uv) {
    return saturate(-tex2Dlod(FullCoc, float4(saturate(uv), 0.0f, 0.0f)).r);
}

float4 Main(PixelInput input) : COLOR0 {
    // Keep every full-resolution texel that contributes to the half-size
    // bilinear footprint, including a branch between half-size centers.
    float2 pixel = input.uv * ScreenData.xy - 0.5f;
    float2 base = floor(pixel);
    float2 other = ceil(pixel);
    float2 low = (base + 0.5f) * ScreenData.zw;
    float2 high = (other + 0.5f) * ScreenData.zw;
    float nearCoc = max(max(NearCoc(low), NearCoc(float2(high.x, low.y))),
        max(NearCoc(float2(low.x, high.y)), NearCoc(high)));
    [branch]
    if (TileData.z <= 0.0f) {
        return float4(nearCoc, 0.0f, 0.0f, 1.0f);
    }
    float2 tile = floor(input.uv * ScreenData.xy / 8.0f);
    float2 tileUv = (tile + 0.5f) * TileData.xy;
    float expanded = tex2Dlod(ExpandedTileMask, float4(tileUv, 0.0f, 0.0f)).r;
    return float4(max(nearCoc, expanded), 0.0f, 0.0f, 1.0f);
}
