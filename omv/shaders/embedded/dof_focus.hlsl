sampler2D PreviousFocus : register(s0);
sampler2D SceneDepth : register(s1);

float4 ScreenData : register(c0);
float4 FrameData : register(c1);
float4 CameraData : register(c2);
float4 FocusData : register(c3);
float4 FocusTiming : register(c4);
float4 DepthData : register(c11);

static const float DepthEpsilon = 0.000001f;
// Valid logarithmic depths start at log2(0.01). This sentinel survives FP16.
static const float NoSubject = -64.0f;
// Keep reciprocal distances in the normal FP16 range across the scene depth
// range. The auto path in dof_coc.hlsl uses the same scale.
static const float FocusPowerScale = 512.0f;

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float SampleLogDepth(float2 uv) {
    float rawDepth = tex2Dlod(SceneDepth, float4(uv, 0.0f, 0.0f)).r;
    if (!(rawDepth >= 0.0f && rawDepth <= 1.0f)) {
        return NoSubject;
    }

    // Measure distance from the clear endpoint before linearizing. Keep the
    // geometry range used by the scene CoC pass.
    float fromClear = DepthData.x > 0.5f ? rawDepth : 1.0f - rawDepth;
    if (fromClear <= DepthEpsilon) {
        return NoSubject;
    }
    float nearZ = max(CameraData.x, 0.01f);
    float farZ = max(CameraData.y, nearZ + 1.0f);
    float distance = (nearZ * farZ) / (fromClear * (farZ - nearZ) + nearZ);
    return distance > CameraData.x && distance < CameraData.y * 0.995f
        ? log2(distance)
        : NoSubject;
}

float ClusterSupport(float depth, float4 inner, float4 outer, float tolerance) {
    if (depth == NoSubject) {
        return 0.0f;
    }
    float4 innerVotes = step(abs(inner - depth), tolerance);
    float4 outerVotes = step(abs(outer - depth), tolerance);
    return dot(innerVotes, 1.0f) + dot(outerVotes, 0.55f);
}

void ConsiderSurface(
    float candidate, float4 inner, float4 outer, float tolerance,
    inout float bestDepth, inout float bestSupport
) {
    float support = ClusterSupport(candidate, inner, outer, tolerance);
    if (support > bestSupport) {
        bestDepth = candidate;
        bestSupport = support;
    }
}

float SelectSurface(float center, float4 inner, float4 outer, float tolerance) {
    if (center != NoSubject) {
        return center;
    }
    float bestDepth = NoSubject;
    float bestSupport = 0.0f;
    ConsiderSurface(inner.x, inner, outer, tolerance, bestDepth, bestSupport);
    ConsiderSurface(inner.y, inner, outer, tolerance, bestDepth, bestSupport);
    ConsiderSurface(inner.z, inner, outer, tolerance, bestDepth, bestSupport);
    ConsiderSurface(inner.w, inner, outer, tolerance, bestDepth, bestSupport);
    ConsiderSurface(outer.x, inner, outer, tolerance, bestDepth, bestSupport);
    ConsiderSurface(outer.y, inner, outer, tolerance, bestDepth, bestSupport);
    ConsiderSurface(outer.z, inner, outer, tolerance, bestDepth, bestSupport);
    ConsiderSurface(outer.w, inner, outer, tolerance, bestDepth, bestSupport);
    // Keep the existing minimum total sample weight for a region without a
    // reliable center, but require that weight to support a single surface.
    return bestSupport >= 2.0f ? bestDepth : NoSubject;
}

float4 Main(PixelInput input) : COLOR0 {
    if (FocusTiming.w > 0.5f) {
        // Preserve manual focus encoding and FP16 rounding in the CoC pass.
        float distance = clamp(FocusData.x, max(CameraData.x, 0.01f), max(CameraData.y, 1.0f));
        float encoded = saturate(log2(distance + 1.0f) / log2(max(CameraData.y, 2.0f) + 1.0f));
        return float4(encoded, NoSubject, NoSubject, 0.0f);
    }

    float4 history = float4(0.0f, NoSubject, NoSubject, 0.0f);
    if (FrameData.w > 0.5f) {
        history = tex2Dlod(PreviousFocus, float4(0.5f, 0.5f, 0.0f, 0.0f));
    }
    float focusPower = history.r;
    float locked = history.g;
    float pending = history.b;
    float elapsed = history.a;
    float frameSeconds = FrameData.y;
    float tolerance = max(log2(1.0f + FocusData.z), 0.025f);

    const float2 centerUv = float2(0.5f, 0.5f);
    // Express both axes in image-height units so the screen footprint stays round.
    float2 radius = FocusData.y * float2(ScreenData.y * ScreenData.z, 1.0f);
    float center = SampleLogDepth(centerUv);
    float4 inner = float4(
        SampleLogDepth(centerUv + float2( 0.45f,  0.0f) * radius),
        SampleLogDepth(centerUv + float2(-0.45f,  0.0f) * radius),
        SampleLogDepth(centerUv + float2( 0.0f,  0.45f) * radius),
        SampleLogDepth(centerUv + float2( 0.0f, -0.45f) * radius)
    );
    float4 outer = float4(
        SampleLogDepth(centerUv + float2( 0.92f,  0.18f) * radius),
        SampleLogDepth(centerUv + float2(-0.18f,  0.92f) * radius),
        SampleLogDepth(centerUv + float2(-0.92f, -0.18f) * radius),
        SampleLogDepth(centerUv + float2( 0.18f, -0.92f) * radius)
    );
    float candidate = SelectSurface(center, inner, outer, tolerance);

    if (candidate == NoSubject) {
        elapsed = pending == NoSubject ? elapsed + frameSeconds : frameSeconds;
        pending = NoSubject;
        if (elapsed >= FocusTiming.y || locked == NoSubject) {
            locked = NoSubject;
            elapsed = 0.0f;
        }
    } else if (locked == NoSubject || abs(candidate - locked) <= tolerance) {
        if (locked == NoSubject || abs(exp2(candidate - locked) - 1.0f) > FocusData.w) {
            locked = candidate;
        }
        pending = NoSubject;
        elapsed = 0.0f;
    } else if (pending == NoSubject || abs(candidate - pending) > tolerance) {
        // Observe a replacement on consecutive frames even when the previous
        // subject has disappeared from the footprint.
        pending = candidate;
        elapsed = 0.0f;
    } else {
        elapsed += frameSeconds;
        float lockedSupport = ClusterSupport(locked, inner, outer, tolerance);
        float validWeight = dot(float4(inner != NoSubject), 1.0f)
            + dot(float4(outer != NoSubject), 0.55f)
            + (center != NoSubject ? 1.20f : 0.0f);
        if (lockedSupport < validWeight * 0.25f || elapsed >= FocusTiming.x) {
            locked = candidate;
            pending = NoSubject;
            elapsed = 0.0f;
        }
    }

    // Hold through a brief loss of depth. Sustained open sky eases toward the
    // world far plane, using the same lens response as an ordinary focus pull.
    float targetPower = locked == NoSubject
        ? FocusPowerScale / max(CameraData.y, 1.0f)
        : FocusPowerScale * exp2(-locked);
    float seconds = targetPower > focusPower ? FocusTiming.x : FocusTiming.y;
    float response = focusPower > 0.0f
        ? 1.0f - exp(-frameSeconds / max(seconds, 0.001f))
        : 1.0f;
    return float4(lerp(focusPower, targetPower, response), locked, pending, elapsed);
}
