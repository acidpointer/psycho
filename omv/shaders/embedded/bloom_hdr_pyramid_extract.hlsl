// Integrate each contributing source texel before reducing spatial detail.
// s0 is point sampled; c9 contains the quarter-resolution extent and the
// display-linear threshold and half-knee prepared by the CPU.
sampler2D BloomScene : register(s0);
float4 ScreenData : register(c0);
float4 FrameData : register(c1);
float4 ExtractData : register(c9);

float4 Main(float2 uv : TEXCOORD0) : COLOR0 {
    float2 origin = 4.0f * floor(uv * ExtractData.xy);
    float2 extent = min(ScreenData.xy - origin, 4.0f);
    float3 sum = 0.0f;
    float valid = 0.0f;
    [loop] for (int y = 0; y < int(extent.y); ++y) {
        [loop] for (int x = 0; x < int(extent.x); ++x) {
            float2 sampleUv = (origin + float2(x, y) + 0.5f) * ScreenData.zw;
            [branch] if (FrameData.w > 0.5f) {
                if (BloomViewmodelPixel(sampleUv)) {
                    continue;
                }
            }
            float3 color = tex2Dlod(BloomScene, float4(sampleUv, 0.0f, 0.0f)).rgb;
            color = all(color >= 0.0f) && all(color <= 65504.0f) ? color : 0.0f;
            float3 linearColor = BloomDecodeDisplay(color);
            float luma = dot(linearColor, float3(0.2126f, 0.7152f, 0.0722f));
            float delta = luma - ExtractData.z;
            float knee = ExtractData.w;
            float soft = clamp(delta + knee, 0.0f, 2.0f * knee);
            float selected = max(delta, soft * soft / (4.0f * knee));
            sum += linearColor * (selected / max(luma, 0.00001f));
            valid += 1.0f;
        }
    }
    // Keep partially covered cells connected to the visible world. A donor
    // cannot expand to more than twice its box-filter energy at a silhouette.
    return float4(min(sum / max(valid, 0.5f * extent.x * extent.y), 65504.0f), 1.0f);
}
