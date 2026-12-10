// Point-sampled depth from the native first-person producer. c7 maps the
// visible image into its viewport within the captured texture allocation.
sampler2D FirstPersonDepth : register(s2);
float4 BloomDepthUv : register(c7);

bool BloomViewmodelPixel(float2 uv) {
    if (any(uv <= 0.0f) || any(uv >= 1.0f)) {
        return false;
    }
    float2 depthUv = uv * BloomDepthUv.xy + BloomDepthUv.zw;
    float depth = tex2Dlod(FirstPersonDepth, float4(depthUv, 0.0f, 0.0f)).r;
    return depth > 0.000001f && depth < 0.999999f;
}
