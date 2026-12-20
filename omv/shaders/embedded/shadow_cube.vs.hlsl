// Adapted from New Vegas Reloaded's ShadowCubeMap.vso.hlsl (GPL-3.0-or-later).
row_major float4x4 ShadowWorld : register(c0);
row_major float4x4 ShadowViewProjection : register(c4);
float4 GeometryData : register(c8);
float4 BoneRows[54] : register(c9);
float4 LightPositionRadius : register(c63);

#ifndef OMV_BLEND_INDEX_ENCODING
#define OMV_BLEND_INDEX_ENCODING 0
#endif

struct VertexInput {
    float4 position : POSITION;
    float4 uv0 : TEXCOORD0;
#ifndef OMV_POINT_RIGID
    float4 blendWeight : BLENDWEIGHT;
    float4 blendIndices : BLENDINDICES;
#endif
};

struct VertexOutput {
    float4 position : POSITION;
    float3 lightVector : TEXCOORD0;
    float2 uv : TEXCOORD1;
};

#ifndef OMV_POINT_RIGID
float3 SkinPosition(VertexInput input) {
#if OMV_BLEND_INDEX_ENCODING == 0
    float4 indices = input.blendIndices.zyxw * 765.01001f;
#elif OMV_BLEND_INDEX_ENCODING == 1
    float4 indices = input.blendIndices.xyzw * 765.01001f;
#else
    float4 indices = input.blendIndices.xyzw * 3.0f;
#endif
    float4 position = float4(input.position.xyz, 1.0f);
    float3 result = 0.0f;
    float4 weights = float4(input.blendWeight.xyz, 1.0f - dot(input.blendWeight.xyz, 1.0f));
    for (int influence = 0; influence < 4; ++influence) {
        int base = indices[influence];
        result += float3(
            dot(BoneRows[base + 0], position),
            dot(BoneRows[base + 1], position),
            dot(BoneRows[base + 2], position)) * weights[influence];
    }
    return result;
}
#endif

VertexOutput Main(VertexInput input) {
    VertexOutput output;
#ifdef OMV_POINT_RIGID
    float4 world = mul(input.position, ShadowWorld);
#else
    float4 world = GeometryData.x == 1.0f
        ? float4(SkinPosition(input), 1.0f)
        : mul(input.position, ShadowWorld);
#endif
    output.position = mul(world, ShadowViewProjection);
    output.lightVector = LightPositionRadius.xyz - world.xyz;
    output.uv = input.uv0.xy;
    return output;
}
