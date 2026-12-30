#if defined(__INTELLISENSE__)
    #include "Pointlights.hlsl"
    #include "PBR.hlsl"
#else
    #include "includes/Pointlights.hlsl"
    #include "includes/PBR.hlsl"
#endif

float4 TESR_PBRData : register(c32);
float4 TESR_PBRExtraData : register(c33);

float getSpecularGlossPower(float glossPower) {
    const float roughnessScale = max(TESR_PBRData.y, 0.043);
    return max(glossPower / (roughnessScale * roughnessScale), 1.0);
}

#if defined(HAIR) && (defined(SPECULAR) || defined(ONLY_SPECULAR))
// SLS2019/2022 and the separate hair passes use a fixed shifted lobe.
// Ordinary material gloss (c27.z) is not a hair input. Keep the continuous
// grazing ramp used by OMV instead of the native jump at N.L = 0.2.
float hairHighlight(float3 normal, float3 viewDir, float3 lightDir, float gloss) {
    float3 shifted = normalize(0.5 * normal + float3(0, 0, 1));
    lightDir = StableNormalize(lightDir);
    float3 halfway = StableHalfway(viewDir, lightDir);
    float delta = dot(shifted, lightDir - halfway);
    float response = pow(1.0 - saturate(abs(delta)), 30.0)
        * saturate(dot(normal, lightDir) + 0.5);
    // An opposed eye and light have no reflection half-vector. The
    // shifted lobe can still peak there because both projections are
    // zero. Limit it by the light projected onto the half-vector.
    return 0.7 * gloss * min(response, shades(lightDir, halfway));
}
#endif

#if defined(ONLY_SPECULAR)
float3 separateHighlight(PbrObjectSurface surface, float att, float3 normal, float3 viewDir,
                         float3 lightDir, float3 color) {
    #ifdef HAIR
        return hairHighlight(normal, viewDir, lightDir, surface.specularStrength) * color * att;
    #else
        lightDir = StableNormalize(lightDir);
        float3 radiance = shades(normal, lightDir) * color * TESR_PBRData.z * att;
        return PBRBoundedSpecular(surface, normal, viewDir, lightDir, radiance);
    #endif
}

float3 getPointLightLighting(float3x3 tbn, float3 offset, float radius, float3 lightColor, float3 viewDir, float3 normal, PbrObjectSurface surface) {
    return separateHighlight(surface, vanillaAtt(offset, radius), normal, viewDir, mul(tbn, offset), lightColor);
}
#endif

// Apply the material once after summing incident light. Match the native
// diffuse ceiling even when the profile boosts gain or changes saturation.
float3 materialDiffuse(float3 incident, float3 albedo, float3 baseColor) {
    return min(incident * albedo * TESR_PBRData.z, incident * baseColor);
}

float3 pointDiffuse(float3 lightDir, float3 color, float att, float3 normal) {
    return shades(normal, StableNormalize(lightDir)) * att * color;
}

#if defined(SPECULAR)
float3 getBoundedLightingWithNativeCeiling(
    float3 lightDir,
    float3 nativeHalfway,
    float att,
    float3 lightColor,
    float3 viewDir,
    float3 normal,
    float3 albedo,
    float gloss,
    float glossPower,
    PbrObjectSurface surface,
    out float3 nativeLighting,
    bool directional = false
) {
    // The replacement needs a per-pixel view vector for its PBR response, but
    // the native high-light vertex rows publish an independently normalized
    // halfway vector in TEXCOORD5..7. Preserve that interpolated value for the
    // native ceiling: rebuilding it per pixel makes the ceiling depend on
    // camera distance and triangle perspective differently from native.
    const float3 interpolatedLight = lightDir;
    lightDir = StableNormalize(lightDir);
    nativeHalfway = StableNormalize(nativeHalfway);
    const float NdotL = shades(normal, directional ? interpolatedLight : lightDir);
    const float nativeNdotH = shades(normal, nativeHalfway);
    const float3 incident = NdotL * lightColor * att;
    const float3 radiance = incident * TESR_PBRData.z;
    const float3 specular = PBRBoundedSpecular(surface, normal, viewDir, lightDir, radiance);

    const float nativeSpecular = gloss * pow(abs(nativeNdotH), glossPower);
    nativeLighting = albedo * incident;
    // Continue the native grazing ramp to unity. The package switches
    // abruptly from 0.7 to 1 at N.L = 0.2, visible when the ceiling binds.
    nativeLighting += nativeSpecular * saturate(NdotL + 0.5)
        * lightColor * att * surface.specularFade;

    return surface.diffuseColor * radiance + specular;
}
#endif

float3 getAmbientLighting(float3 ambient, float3 albedo) {
    return ambient * TESR_PBRData.w * albedo;
}
