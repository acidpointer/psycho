// OMV temporal AA depth rejection key. World alpha remains engine-owned.

sampler2D SceneDepth : register(s0);

float4 CameraData : register(c0);
float4 RasterJitter : register(c1);
float4 ScreenData : register(c2);

float4 Main(float2 uv : TEXCOORD0) : COLOR0 {
    float2 depthUv;
    bool geometry;
    bool reversed = CameraData.z > 0.5;
    float rawDepth = SampleTemporalDepth(SceneDepth, uv, RasterJitter.xy, ScreenData, reversed, depthUv, geometry);
    if (SkyDepth(rawDepth, reversed)) {
        return float4(-1.0, 0.0, 0.0, 1.0);
    }
    if (!geometry) {
        return float4(2.0, 0.0, 0.0, 1.0);
    }
    float farZ = max(CameraData.y, max(CameraData.x, 0.01) + 1.0);
    float linearDepth = LinearDepth(rawDepth, CameraData);
    float key = saturate(log2(linearDepth + 1.0) / max(log2(farZ + 1.0), 0.001));
    return float4(key, 0.0, 0.0, 1.0);
}
