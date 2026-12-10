sampler2D SceneColor : register(s0);

float4 ScreenData : register(c0);
float4 FrameData : register(c1);
float4 ExtractTarget : register(c9);
float4 OptionData0 : register(c3);
float4 OptionData1 : register(c4);
float4 OptionData2 : register(c5);

static const float3 LumaFactors = float3(0.2126f, 0.7152f, 0.0722f);

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float3 SampleColor(float2 uv) {
    return tex2Dlod(SceneColor, float4(uv, 0.0f, 0.0f)).rgb;
}

float Luma(float3 color) {
    return dot(color, LumaFactors);
}

float Smooth01(float value) {
    value = saturate(value);
    return value * value * (3.0f - 2.0f * value);
}

float4 WorldTap(float2 uv, float2 pixel) {
    [branch] if (FrameData.w < 0.5f) {
        return float4(SampleColor(uv), 1.0f);
    }
    // Reconstruct the bilinear footprint at texel centers so each color
    // contributor uses depth from that same image position.
    float2 fraction = frac(pixel);
    float2 origin = floor(pixel);
    float4 sum = 0.0f;
    [loop] for (int i = 0; i < 4; ++i) {
        float2 corner = float2(frac(float(i) * 0.5f) * 2.0f, floor(float(i) * 0.5f));
        float2 blend = lerp(1.0f - fraction, fraction, corner);
        float weight = blend.x * blend.y;
        // Aligned taps have zero-weight neighbors. Their color and coverage
        // are irrelevant, including on the outer diagonal of a full 4x4 cell.
        [branch] if (weight == 0.0f) {
            continue;
        }
        float2 sampleUv = (clamp(origin + corner, 0.0f, ScreenData.xy - 1.0f) + 0.5f) * ScreenData.zw;
        if (!BloomViewmodelPixel(sampleUv)) {
            sum += float4(SampleColor(sampleUv), 1.0f) * weight;
        }
    }
    return sum;
}

float3 BrightExtract(float3 color) {
    float luma = Luma(color);
    float threshold = saturate(OptionData0.y);
    float knee = max(OptionData0.w, 0.001f);
    float bright = Smooth01((luma - threshold + knee) / max(knee * 2.0f, 0.001f));
    float strength = saturate((luma - threshold + knee) / max(1.0f - threshold + knee, 0.001f));
    float3 chroma = lerp(float3(luma, luma, luma), color, 0.72f);
    return chroma * bright * strength;
}

float3 AtmosphereExtract(float3 color) {
    float atmosphere = saturate(OptionData2.w);
    float luma = Luma(color);
    float mid = Smooth01((luma - 0.18f) / 0.62f);
    float antiWhite = 1.0f - Smooth01((luma - 0.92f) / 0.18f);
    return color * mid * antiWhite * atmosphere * 0.18f;
}

float4 Main(PixelInput input) : COLOR0 {
    float2 texel = ScreenData.zw;
    float2 center = 0.0f;
    [branch] if (FrameData.w > 0.5f) {
        // Recover the source lattice from the actual output pixel index.
        // Integer reduction ratios then keep aligned taps exactly aligned.
        float2 cell = floor(input.uv * ExtractTarget.xy);
        center = (cell + 0.5f) * ExtractTarget.zw - 0.5f;
    }
    float4 footprint = WorldTap(input.uv, center) * 0.36f;
    [loop] for (int i = 0; i < 4; ++i) {
        float2 corner = float2(frac(float(i) * 0.5f) * 2.0f, floor(float(i) * 0.5f));
        float2 offset = (corner - 0.5f) * 3.0f;
        footprint += WorldTap(input.uv + offset * texel, center + offset) * 0.16f;
    }

    float3 color = footprint.rgb / max(footprint.a, 0.5f);

    float3 extracted = BrightExtract(color) + AtmosphereExtract(color);
    return float4(saturate(extracted), 1.0f);
}
