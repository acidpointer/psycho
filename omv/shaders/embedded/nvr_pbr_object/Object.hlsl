#if defined(__INTELLISENSE__)
    #include "Pointlights.hlsl"
    #include "PBR.hlsl"
#else
    #include "includes/Pointlights.hlsl"
    #include "includes/PBR.hlsl"
#endif

float4 TESR_PBRData : register(c32);
float4 TESR_PBRExtraData : register(c33);

float getRoughness(float gloss) {
    return clamp((1 - saturate(gloss)) * TESR_PBRData.y, 0.043, 1.0);
}

float getSpecularGlossPower(float glossPower) {
    const float roughnessScale = max(TESR_PBRData.y, 0.043);
    return max(glossPower / (roughnessScale * roughnessScale), 1.0);
}

float getRoughness(float glossmap, float meshgloss){
    // return pow(glossmap, log(meshgloss));    
    // no gloss = 1
    // full gloss = 0

    return saturate(1 - log(meshgloss) / 4 * glossmap);
    // return 1 - saturate(log(meshgloss)/4 + glossmap);
    // return pow(1 - glossmap, meshgloss);
}

// Vanilla
float3 getVanillaLighting(float3 lightDir, float radius, float3 lightColor, float3 viewDir, float3 normal, float3 albedo, float gloss, float glossPower) {
    float att = vanillaAtt(lightDir, radius);

    lightDir = normalize(lightDir);
    viewDir = normalize(viewDir);
    float3 halfwayDir = normalize(lightDir + viewDir);
    
    float NdotL = shades(normal.xyz, lightDir.xyz);
    
    #if defined(ONLY_SPECULAR)
        float specStrength = gloss * pow(abs(shades(normal.xyz, halfwayDir.xyz)), glossPower);
        float3 lighting = saturate(((0.2 >= NdotL ? (specStrength * saturate(NdotL + 0.5)) : specStrength) * lightColor.rgb) * att);
    #elif defined(SPECULAR)
        float specStrength = gloss * pow(abs(shades(normal.xyz, halfwayDir.xyz)), glossPower);
        float3 lighting = albedo.rgb * NdotL * lightColor.rgb * att;
        lighting += saturate(((0.2 >= NdotL ? (specStrength * saturate(NdotL + 0.5)) : specStrength) * lightColor.rgb) * att);
    #else
        float3 lighting = albedo.rgb * NdotL * lightColor.rgb * att;
    #endif
    
    return lighting;
}

float3 getVanillaLightingAtt(float3 lightDir, float att, float3 lightColor, float3 viewDir, float3 normal, float3 albedo, float gloss, float glossPower) {
    lightDir = normalize(lightDir);
    viewDir = normalize(viewDir);
    float3 halfwayDir = normalize(lightDir + viewDir);
    
    float NdotL = shades(normal.xyz, lightDir.xyz);
    
    #if defined(ONLY_SPECULAR)
        float specStrength = gloss * pow(abs(shades(normal.xyz, halfwayDir.xyz)), glossPower);
        float3 lighting = saturate(((0.2 >= NdotL ? (specStrength * saturate(NdotL + 0.5)) : specStrength) * lightColor.rgb) * att);
    #elif defined(SPECULAR)
        float specStrength = gloss * pow(abs(shades(normal.xyz, halfwayDir.xyz)), glossPower);
        float3 lighting = albedo.rgb * NdotL * lightColor.rgb * att;
        lighting += saturate(((0.2 >= NdotL ? (specStrength * saturate(NdotL + 0.5)) : specStrength) * lightColor.rgb) * att);
    #else
        float3 lighting = albedo.rgb * NdotL * lightColor.rgb * att;
    #endif
    
    return lighting;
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
        return PBRBoundedSpecular(surface, att, normal, viewDir, lightDir, color * TESR_PBRData.z);
    #endif
}

float3 getPointLightLighting(float3x3 tbn, float3 offset, float radius, float3 lightColor, float3 viewDir, float3 normal, PbrObjectSurface surface) {
    return separateHighlight(surface, vanillaAtt(offset, radius), normal, viewDir, mul(tbn, offset), lightColor);
}
#endif

// Accumulate the native diffuse limit in the same space as ADTS10.
// Ordinary gloss is independently bounded, so it stays outside this limit.
float3 getMaterialLighting(float3 lightDir, float att, float3 color, float3 viewDir,
                           float3 normal, PbrObjectSurface surface, inout float3 incident,
                           inout float3 specularSum, bool directional = false) {
    #if defined(HAIR) || defined(LOD)
        // SLS2002 and the hair material passes keep diffuse independent
        // of the eye. Only the hair highlight follows the camera.
        #ifdef SPECULAR
            float highlight = hairHighlight(normal, viewDir, lightDir, surface.specularStrength);
            specularSum += saturate(highlight * color * surface.specularFade);
        #endif
        float3 direction = directional ? lightDir : StableNormalize(lightDir);
        float3 radiance = shades(normal, direction) * att * color;
        incident += radiance;
        return radiance;
    #elif defined(SPECULAR)
        return PBRBounded(surface, normal, viewDir, lightDir, color, att, TESR_PBRData.z,
                          incident, specularSum, directional);
    #else
        return PBRDiffuse(lightDir, color, att, viewDir, normal, incident, directional);
    #endif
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
    const float3 pbrHalfway = StableHalfway(viewDir, lightDir);
    nativeHalfway = StableNormalize(nativeHalfway);
    const float NdotL = shades(normal, directional ? interpolatedLight : lightDir);
    const float pbrNdotH = shades(normal, pbrHalfway);
    const float nativeNdotH = shades(normal, nativeHalfway);
    const float LdotH = shades(lightDir, pbrHalfway);

    const float3 pbrLightColor = lightColor * TESR_PBRData.z;
    const float3 fresnel = Fresnel(float(0.04).rrr, (1.0).xxx, LdotH);
    const float distribution = pow(pbrNdotH, surface.materialResponse) * surface.distributionScale;
    const float3 radiance = NdotL * pbrLightColor * att;
    const float3 diffuse = (1 - fresnel) * surface.diffuseColor * radiance;
    const float3 specular = fresnel * distribution * radiance;

    const float nativeSpecular = gloss * pow(abs(nativeNdotH), glossPower);
    nativeLighting = albedo * NdotL * lightColor * att;
    // Continue the native grazing ramp to unity. The package switches
    // abruptly from 0.7 to 1 at N.L = 0.2, visible when the ceiling binds.
    nativeLighting += nativeSpecular * saturate(NdotL + 0.5)
        * lightColor * att * surface.specularFade;

    return diffuse + saturate(specular * surface.specularStrength) * surface.specularFade;
}
#endif

float3 getAmbientLighting(float3 ambient, float3 albedo) {
    return ambient * TESR_PBRData.w * albedo;
}
