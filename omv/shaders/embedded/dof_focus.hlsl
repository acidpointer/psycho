sampler2D PreviousFocus : register(s0);
sampler2D SceneDepth : register(s1);

float4 ScreenData : register(c0);
float4 FrameData : register(c1);
float4 CameraData : register(c2);
float4 FocusData : register(c3);
float4 FocusTiming : register(c4);
float4 DepthData : register(c11);
float4 FocusView : register(c12);
float4 WorldDepthUv : register(c15);
float4 DepthPolicy : register(c16);
float4 WorldDepthBounds : register(c17);

// Valid logarithmic depths start at log2(0.01). This sentinel survives FP16.
static const float NoSubject = -64.0f;
// Keep reciprocal distances in the normal FP16 range across the scene depth
// range. The auto path in dof_coc.hlsl uses the same scale.
static const float FocusPowerScale = 512.0f;
// Retain the shipped deep-focus distance independently of the artistic
// distant blur settings. Clamp to the active projection at use.
static const float DeepFocusDistance = 21551.82f;
static const float DropoutSeconds = 0.28f;
static const float UnsupportedConfirmSeconds = 1.0f / 60.0f;

struct PixelInput {
    float2 uv : TEXCOORD0;
};

float SampleLogDepth(float2 uv) {
    float2 depthUv = clamp(uv, WorldDepthBounds.xy, WorldDepthBounds.zw);
    float rawDepth = tex2Dlod(SceneDepth, float4(depthUv, 0.0f, 0.0f)).r;
    if (!(rawDepth >= 0.0f && rawDepth <= 1.0f)) {
        return NoSubject;
    }

    // Measure distance from the clear endpoint before linearizing. Keep the
    // geometry range used by the scene CoC pass.
    float fromClear = DepthData.x > 0.5f ? rawDepth : 1.0f - rawDepth;
    if (fromClear <= DepthData.z) {
        return NoSubject;
    }
    float nearZ = max(CameraData.x, 0.01f);
    float farZ = max(CameraData.y, nearZ + 1.0f);
    float distance = (nearZ * farZ) / (fromClear * (farZ - nearZ) + nearZ);
    return distance > CameraData.x && distance < CameraData.y * 0.995f
        ? log2(distance)
        : NoSubject;
}

float ClusterSupport(float depth, float center, float4 inner, float4 outer, float tolerance) {
    if (depth == NoSubject) {
        return 0.0f;
    }
    float4 innerVotes = step(abs(inner - depth), tolerance);
    float4 outerVotes = step(abs(outer - depth), tolerance);
    return dot(innerVotes, 1.0f) + dot(outerVotes, 0.55f)
        + step(abs(center - depth), tolerance) * 1.4f;
}

void ConsiderSurface(
    float candidate, float center, float4 inner, float4 outer, float tolerance,
    inout float bestDepth, inout float bestSupport
) {
    float support = ClusterSupport(candidate, center, inner, outer, tolerance);
    if (support > bestSupport) {
        bestDepth = candidate;
        bestSupport = support;
    }
}

float SelectSurface(float center, float4 inner, float4 outer, float tolerance, out float support) {
    float bestDepth = center;
    float centerSupport = ClusterSupport(center, center, inner, outer, tolerance);
    support = centerSupport;
    ConsiderSurface(inner.x, center, inner, outer, tolerance, bestDepth, support);
    ConsiderSurface(inner.y, center, inner, outer, tolerance, bestDepth, support);
    ConsiderSurface(inner.z, center, inner, outer, tolerance, bestDepth, support);
    ConsiderSurface(inner.w, center, inner, outer, tolerance, bestDepth, support);
    ConsiderSurface(outer.x, center, inner, outer, tolerance, bestDepth, support);
    ConsiderSurface(outer.y, center, inner, outer, tolerance, bestDepth, support);
    ConsiderSurface(outer.z, center, inner, outer, tolerance, bestDepth, support);
    ConsiderSurface(outer.w, center, inner, outer, tolerance, bestDepth, support);
    // An isolated reticle hit is eligible, but it cannot beat two central
    // taps on another surface or qualify for the short confirmation window.
    if (support < 2.0f) {
        support = centerSupport;
        return center;
    }
    return bestDepth;
}

float2 AdvanceLens(float2 lens, float target, float frameSeconds) {
    if (lens.x <= 0.0f) {
        return float2(target, 0.0f);
    }

    // Store signed log velocity so even the fastest supported pull remains
    // representable in FP16. The derivative remains continuous on retarget.
    float speed = sign(lens.y) * (exp2(abs(lens.y)) - 1.0f);
    float offset = lens.x - target;
    float seconds = offset < 0.0f ? FocusTiming.x : FocusTiming.y;
    // A critically damped step has 5% residual at omega*t ~= 4.74.
    // Match the old response's roughly three time constants to settle.
    float omega = 1.58f / max(seconds, 0.001f);
    float decay = exp(-omega * frameSeconds);
    float travel = (speed + omega * offset) * frameSeconds;
    float nextOffset = (offset + travel) * decay;
    float power = target + nextOffset;
    speed = (speed - omega * travel) * decay;
    float minPower = FocusPowerScale / max(CameraData.y, 1.0f);
    float maxPower = FocusPowerScale / max(CameraData.x, 0.01f);
    if (offset * nextOffset <= 0.0f) {
        return float2(target, 0.0f);
    }
    if (power < minPower || power > maxPower) {
        return float2(clamp(power, minPower, maxPower), 0.0f);
    }
    return float2(power, sign(speed) * log2(1.0f + abs(speed)));
}

float3 TrackSubject(float3 history, float frameSeconds) {
    float locked = history.r;
    [branch]
    if (FocusView.w > 0.5f) {
        // Continue moving the lens toward the locked subject, but discard
        // confirmation from transient surfaces crossed during a pan.
        return float3(locked, NoSubject, 0.0f);
    }
    float pending = history.g;
    float elapsed = history.b;
    float tolerance = log2(1.0f + FocusData.z);

    float2 centerUv = 0.5f * WorldDepthUv.xy + WorldDepthUv.zw;
    // Express both axes in image-height units so the screen footprint stays round.
    float2 radius = FocusData.y * float2(ScreenData.y * ScreenData.z, 1.0f) * WorldDepthUv.xy;
    float center = SampleLogDepth(centerUv);
    float4 inner = float4(
        SampleLogDepth(centerUv + float2( FocusView.x,  0.0f) * radius),
        SampleLogDepth(centerUv + float2(-FocusView.x,  0.0f) * radius),
        SampleLogDepth(centerUv + float2( 0.0f,  0.10f) * radius),
        SampleLogDepth(centerUv + float2( 0.0f, -0.10f) * radius)
    );
    float2 outerRadius = radius * FocusView.y;
    float4 outer = float4(
        SampleLogDepth(centerUv + float2( 0.92f,  0.18f) * outerRadius),
        SampleLogDepth(centerUv + float2(-0.18f,  0.92f) * outerRadius),
        SampleLogDepth(centerUv + float2(-0.92f, -0.18f) * outerRadius),
        SampleLogDepth(centerUv + float2( 0.18f, -0.92f) * outerRadius)
    );
    float candidateSupport;
    float candidate = SelectSurface(center, inner, outer, tolerance, candidateSupport);

    if (candidate == NoSubject) {
        elapsed = pending == NoSubject ? elapsed + frameSeconds : frameSeconds;
        pending = NoSubject;
        if (elapsed >= DropoutSeconds || locked == NoSubject) {
            locked = NoSubject;
            elapsed = 0.0f;
        }
    } else if ((locked == NoSubject && candidateSupport >= 2.0f) || abs(candidate - locked) <= tolerance) {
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
        float lockedSupport = ClusterSupport(locked, center, inner, outer, tolerance);
        float confirm = candidateSupport >= 2.0f && lockedSupport < candidateSupport * 0.25f
            ? UnsupportedConfirmSeconds : FocusView.z;
        if (elapsed >= confirm) {
            locked = candidate;
            pending = NoSubject;
            elapsed = 0.0f;
        }
    }

    return float3(locked, pending, elapsed);
}

float4 Main(PixelInput input) : COLOR0 {
    // Update lens and subject texels from the same previous completed frame.
    float3 history = float3(NoSubject, NoSubject, 0.0f);
    if (FrameData.w > 0.5f) {
        history = tex2Dlod(PreviousFocus, float4(0.75f, 0.5f, 0.0f, 0.0f)).rgb;
        if (DepthPolicy.x > 0.5f) {
            history.gb = float2(NoSubject, 0.0f);
        }
    }
    float3 subject = TrackSubject(history, FrameData.y);
    if (input.uv.x > 0.5f) {
        return float4(subject, 0.0f);
    }
    // Hold through a brief loss of depth. Sustained open sky eases toward the
    // gameplay deep-focus distance using the same damped lens motion.
    float deepFocus = clamp(DeepFocusDistance, max(CameraData.x, 0.01f), CameraData.y);
    float targetPower = subject.r == NoSubject
        ? FocusPowerScale / deepFocus
        : FocusPowerScale * exp2(-subject.r);
    float2 lens = 0.0f;
    if (FrameData.w > 0.5f) {
        lens = tex2Dlod(PreviousFocus, float4(0.25f, 0.5f, 0.0f, 0.0f)).rg;
    }
    return float4(AdvanceLens(lens, targetPower, FrameData.y), 0.0f, 0.0f);
}
