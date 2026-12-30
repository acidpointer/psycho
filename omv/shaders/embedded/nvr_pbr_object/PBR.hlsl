// PBR calculations.
#if defined(__INTELLISENSE__)
    #include "Helpers.hlsl"
#endif

float3 SafeNormalize(float3 value, float3 fallback) {
    float lengthSquared = dot(value, value);
    return lengthSquared > 1e-8 ? value * rsqrt(lengthSquared) : fallback;
}

float3 StableNormalize(float3 value) {
    float lengthSquared = dot(value, value);
    return value * rsqrt(max(lengthSquared, 1e-8));
}

float3 StableHalfway(float3 eyeDir, float3 lightDir) {
    float3 halfway = eyeDir + lightDir;
    float lengthSquared = dot(halfway, halfway);
    return halfway * rsqrt(max(lengthSquared, 1e-8));
}

struct PbrObjectSurface {
    float3 diffuseColor;
    float materialResponse;
    float distributionScale;
    float specularStrength;
    float specularFade;
};

PbrObjectSurface PreparePbrObjectSurface(float3 albedo, float materialResponse, float specularStrength, float specularFade) {
    PbrObjectSurface surface;
    // Native direct-light units already include the Lambert PI factor.
    surface.diffuseColor = albedo;
    surface.materialResponse = materialResponse;
    surface.distributionScale = (materialResponse + 2.0) * 0.125;
    surface.specularStrength = saturate(specularStrength);
    surface.specularFade = saturate(specularFade);
    return surface;
}

// Only the highlight follows the eye. Native diffuse lighting and object
// LOD use incident light directly, including at the specular fade endpoint.
// The caller supplies a unit light direction for the lobe and the original
// incidence in radiance (interpolated sunlight or normalized point light).
float3 PBRBoundedSpecular(PbrObjectSurface surface, float3 normal, float3 eyeDir,
                          float3 lightDir, float3 radiance) {
    float3 halfway = StableHalfway(eyeDir, lightDir);
    float grazing = 1.0 - shades(lightDir, halfway);
    float squared = grazing * grazing;
    float fresnel = 0.04 + 0.96 * (squared * squared * grazing);
    float distribution = pow(shades(normal, halfway), surface.materialResponse) * surface.distributionScale;
    float3 specular = fresnel * distribution * radiance;
    return saturate(specular * surface.specularStrength) * surface.specularFade;
}
