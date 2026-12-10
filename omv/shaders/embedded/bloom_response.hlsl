// The exposure path already uses a gamma-2.2 display convention. Extend that
// approximation continuously above display white so float highlights remain
// ordered. This operates on the display image after native tone mapping.
float3 BloomDecodeDisplay(float3 color) {
    return pow(saturate(color), 2.2f) + max(color - 1.0f, 0.0f) * 2.2f;
}

float3 BloomEncodeDisplay(float3 color) {
    return pow(saturate(color), 1.0f / 2.2f) + max(color - 1.0f, 0.0f) / 2.2f;
}

float3 BloomTint(float3 color, float saturation, float warmth) {
    float luma = dot(color, float3(0.2126f, 0.7152f, 0.0722f));
    float3 tint = warmth >= 0.0f
        ? lerp(1.0f.xxx, float3(1.08f, 1.02f, 0.90f), warmth)
        : lerp(1.0f.xxx, float3(0.94f, 0.99f, 1.08f), -warmth);
    return max(lerp(luma.xxx, color, saturation), 0.0f) * tint;
}

float3 ComposeBloom(float3 base, float3 glow, float shoulder, bool multiscale) {
    [branch] if (multiscale) {
        float3 linearBase = BloomDecodeDisplay(base);
        float3 scattered = glow / (1.0f + shoulder * linearBase);
        return base + (BloomEncodeDisplay(linearBase + scattered) - BloomEncodeDisplay(linearBase));
    }
    float3 additive = glow * max(1.0f - base * (0.25f + shoulder * 0.55f), 0.0f);
    float3 screen = (1.0f - saturate(base)) * saturate(glow);
    return base + lerp(additive, screen, shoulder * 0.70f);
}
