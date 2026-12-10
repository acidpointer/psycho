sampler2D SceneDepth : register(s0);
sampler2D FirstPersonDepth : register(s1);
sampler2D FocusTexture : register(s2);

float4 CameraData : register(c2);
float4 FocusData : register(c3);
float4 FocusTiming : register(c4);
float4 StrengthData : register(c5);
float4 RadiusData : register(c6);
float4 DistantData : register(c7);
float4 DepthData : register(c11);
float4 FirstPersonCamera : register(c13);
float4 ViewmodelDepthUv : register(c14);
float4 WorldDepthUv : register(c15);
float4 DepthPolicy : register(c16);
float4 WorldDepthBounds : register(c17);
float4 WorldDepthLattice : register(c18);

// The automatic focus pass stores this scale times reciprocal distance.
static const float FocusPowerScale = 512.0f;

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float LinearizeDepth(float rawDepth, float nearZ, float farZ, bool reversedDepth) {
    nearZ = max(nearZ, 0.01f);
    farZ = max(farZ, nearZ + 1.0f);
    float fromClear = reversedDepth ? rawDepth : 1.0f - rawDepth;
    return (nearZ * farZ) / (fromClear * (farZ - nearZ) + nearZ);
}

bool LoadFirstPersonDepth(float2 uv, out float linearDepth, out bool protectedViewmodel) {
    protectedViewmodel = false;
    if (FirstPersonCamera.w < 0.5f) {
        linearDepth = 0.0f;
        return false;
    }
    float rawDepth = tex2Dlod(FirstPersonDepth, float4(uv * ViewmodelDepthUv.xy + ViewmodelDepthUv.zw, 0.0f, 0.0f)).r;
    if (!(rawDepth >= 0.0f && rawDepth <= 1.0f)) {
        linearDepth = 0.0f;
        return false;
    }
    bool reversedDepth = DepthData.y > 0.5f;
    // Aiming needs coverage only. An actual depth write, including on the
    // near endpoint, protects the first-person receiver without reconstruction.
    protectedViewmodel = FirstPersonCamera.z > 0.5f
        && (reversedDepth ? rawDepth > 0.0f : rawDepth < 1.0f);
    bool empty = (reversedDepth ? rawDepth : 1.0f - rawDepth) <= DepthPolicy.y;
    if (protectedViewmodel || empty || DepthData.w < 0.5f) {
        linearDepth = 0.0f;
        return false;
    }
    linearDepth = LinearizeDepth(
        rawDepth,
        FirstPersonCamera.x,
        FirstPersonCamera.y,
        reversedDepth
    );
    return linearDepth > 0.0f;
}

float FromClearDepth(float2 uv, bool reversedDepth) {
    float rawDepth = tex2Dlod(SceneDepth, float4(uv, 0.0f, 0.0f)).r;
    return rawDepth >= 0.0f && rawDepth <= 1.0f
        ? (reversedDepth ? rawDepth : 1.0f - rawDepth)
        : 0.0f;
}

float LoadWorldDepth(float2 uv) {
    float2 depthUv = clamp(uv * WorldDepthUv.xy + WorldDepthUv.zw, WorldDepthBounds.xy, WorldDepthBounds.zw);
    bool reversedDepth = DepthData.x > 0.5f;
    float fromClear = FromClearDepth(depthUv, reversedDepth);
    [branch]
    if (DepthPolicy.z > 0.5f) {
        // Current color is bilinear on this raster when remapped or resolved
        // by TAA. Its frontmost contributing texel can contain a thin
        // silhouette even if the nearest point is behind that geometry.
        float2 raster = depthUv * WorldDepthLattice.xy;
        float2 center = floor(raster) + 0.5f;
        float2 other = (center + sign(raster - center)) * WorldDepthLattice.zw;
        center *= WorldDepthLattice.zw;
        other = clamp(other, WorldDepthBounds.xy, WorldDepthBounds.zw);
        fromClear = max(fromClear, FromClearDepth(float2(other.x, center.y), reversedDepth));
        fromClear = max(fromClear, FromClearDepth(float2(center.x, other.y), reversedDepth));
        fromClear = max(fromClear, FromClearDepth(other, reversedDepth));
    }
    if (fromClear <= DepthData.z) {
        return CameraData.y;
    }
    return LinearizeDepth(fromClear, CameraData.x, CameraData.y, true);
}

float OpticalFalloff(float inverseDistanceDelta, float inverseFocus, float focusWidth) {
    float normalizedDelta = inverseDistanceDelta
        / max(inverseFocus * focusWidth, 0.0000001f);
    float squaredDelta = min(normalizedDelta * normalizedDelta, 32.0f);
    return 1.0f - exp2(-squaredDelta);
}

float OpticalOpacity(float coc, float radius) {
    // Keep the legacy low-radius blend. Only a footprint spanning several
    // half-resolution texels can replace the sharp background completely.
    return lerp(coc, 1.0f, smoothstep(2.0f, 8.0f, radius))
        * smoothstep(0.5f, 2.0f, radius);
}

float2 BlurData(float linearDepth, float inverseFocus, bool firstPerson, bool manual) {
    bool nearEnabled = RadiusData.x > 0.001f && StrengthData.x > 0.001f;
    bool farEnabled = RadiusData.y > 0.001f;

    float inverseDepth = rcp(max(linearDepth, 0.01f));
    // Keep the close-up response. Beyond the existing 2000-unit gameplay
    // focus reference, hold the optical width in reciprocal depth so distant
    // scenery does not defocus just because the lens racks farther out.
    float opticalWidth = manual || firstPerson ? inverseFocus : max(inverseFocus, 1.0f / 2000.0f);
    float nearCoc = nearEnabled
        ? OpticalFalloff(
            max(inverseDepth - inverseFocus, 0.0f),
            opticalWidth,
            max(FocusTiming.z, 0.001f)
        ) * StrengthData.x
        : 0.0f;
    float farFalloff = farEnabled
        ? OpticalFalloff(
            max(inverseFocus - inverseDepth, 0.0f),
            opticalWidth,
            max(DistantData.w, 0.001f)
        )
        : 0.0f;
    float farCoc = farFalloff * StrengthData.y;

    if (firstPerson) {
        nearCoc *= StrengthData.z;
        farCoc *= StrengthData.z;
    }
    if (nearCoc > 0.0f) {
        return float2(-saturate(nearCoc), 0.0f);
    }

    farCoc = saturate(farCoc);
    float distantCoc = farEnabled && !firstPerson
        ? smoothstep(DistantData.x, DistantData.y, linearDepth) * StrengthData.w
        : 0.0f;
    if (!manual) {
        // Keep the focal band independent of the optical aperture. In deep
        // focus the optical radius may stay subpixel even at infinity.
        distantCoc *= smoothstep(0.0f, inverseFocus * DistantData.w, inverseFocus - inverseDepth);
    }
    float opticalOpacity = manual ? farCoc : OpticalOpacity(farCoc, farCoc * CameraData.w);
    float2 result = saturate(float2(max(farCoc, distantCoc), max(opticalOpacity, distantCoc)));

    // Clear depth and finite geometry share the same far CoC. Fade the
    // optional sky boost across the old finite-sky interval so it can never
    // put a second, discrete plane in the middle of the background.
    float skyWeight = farEnabled && !firstPerson && RadiusData.w > 0.0f
        ? smoothstep(CameraData.y * 0.995f, CameraData.y, linearDepth)
        : 0.0f;
    return float2(max(result.x, skyWeight * DistantData.z), lerp(result.y, 1.0f, skyWeight * RadiusData.w));
}

float4 Main(PixelInput input) : COLOR0 {
    float linearDepth;
    bool protectedViewmodel;
    bool firstPerson = LoadFirstPersonDepth(input.uv, linearDepth, protectedViewmodel);
    if (protectedViewmodel) {
        // The positive tag is outside the far radius range and contributes no
        // near radius. Negative opacity excludes the receiver in composition.
        return float4(6.0f, -1.0f, 0.0f, 1.0f);
    }
    if (!firstPerson) {
        linearDepth = LoadWorldDepth(input.uv);
    }

    bool manual = FocusTiming.w > 0.5f;
    float inverseFocus = rcp(FocusData.x);
    [branch]
    if (!manual) {
        float focus = tex2Dlod(FocusTexture, float4(0.25f, 0.5f, 0.0f, 0.0f)).r;
        inverseFocus = max(focus / FocusPowerScale, rcp(max(CameraData.y, 1.0f)));
    }
    return float4(BlurData(linearDepth, inverseFocus, firstPerson, manual), 0.0f, 1.0f);
}
