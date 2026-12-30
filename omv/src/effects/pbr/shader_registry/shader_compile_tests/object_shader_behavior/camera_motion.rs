//! Compare shipped object passes across changes in eye position and projection.
//! The parent owns the D3D9 draw, native package bytecode and readback.

use super::{
    NATIVE_SUN_LOD_PIXEL, NATIVE_SUN_VERTEX, ObjectDraw, TEST_SIZE, object_pair, specular_draw,
};

#[test]
fn object_sun_keeps_native_incidence_across_the_distance_handoff() {
    let draw = ObjectDraw::new();
    let native = draw.render(NATIVE_SUN_VERTEX, NATIVE_SUN_LOD_PIXEL);
    for (v, p) in [(2000, 2002), (2012, 2017), (2022, 2031), (2025, 2034)] {
        let (vertex, pixel) = object_pair((v, p));
        let output = draw.render(&vertex, &pixel);
        for (actual, expected) in output.iter().zip(&native) {
            let row_start = (TEST_SIZE * (TEST_SIZE / 2)) as usize;
            let indices = row_start + 4..row_start + TEST_SIZE as usize - 4;
            for x in indices {
                let brightness = actual[x][0];
                let native = expected[x][0];
                assert!(
                    brightness <= native + 0.012 && brightness >= native * 0.85 - 0.012,
                    "SLS {v}/{p} changed sunlight incidence at x={}: PBR={brightness}, native={native}",
                    x - row_start
                );
                assert!((actual[x][3] - expected[x][3]).abs() < 0.002);
            }
        }
    }
}

#[test]
fn object_diffuse_matches_distant_sun_across_camera_motion() {
    // At zero gloss fade the native material rows and PS2002 use the same
    // interpolated sunlight. Compare the full image, including the moving
    // terminator on a coarse face, with no ambient, fog or emission.
    let mut draw = ObjectDraw::new();
    draw.vs[25] = [0.96_f32.sqrt(), 0.0, 0.2, 0.0];
    let pairs = [
        (2000, 2000),
        (2012, 2017),
        (2020, 2029),
        (2022, 2031),
        (2025, 2034),
    ];
    let shaders = pairs.map(object_pair);
    for flat in [false, true] {
        if flat {
            draw.flatten_frame();
        }
        let native = draw.render(NATIVE_SUN_VERTEX, NATIVE_SUN_LOD_PIXEL);
        for x in [-100.0, 0.0, 100.0] {
            draw.vs[16] = [x, 0.0, 1.5, 0.0];
            for (pair, (v, p)) in pairs.iter().zip(&shaders) {
                let output = draw.render(v, p);
                for (actual, expected) in output.iter().flatten().zip(native.iter().flatten()) {
                    for c in 0..4 {
                        assert!(
                            (actual[c] - expected[c]).abs() < 0.002,
                            "{pair:?} flat={flat} eye={x}: {actual:?} vs {expected:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn object_diffuse_keeps_point_light_color_when_only_the_eye_moves() {
    let mut draw = ObjectDraw::new();
    draw.flatten_frame();
    draw.vs[26] = [4.0, 0.0, 1.5, 5.0];
    draw.ps[19] = draw.vs[26];
    draw.ps[3] = [0.0; 4];
    draw.ps[4] = [1.0, 0.5, 0.25, 0.0];
    draw.vs[17][2] = 2.0;
    draw.ps[2][3] = 2.0;
    for pair in [(2008, 2011), (2016, 2023), (2022, 2031), (2025, 2034)] {
        let (v, p) = object_pair(pair);
        let [front, side] = [[0.0, 0.0, 100.0, 0.0], [-100.0, 0.0, 1.5, 0.0]].map(|eye| {
            draw.vs[16] = eye;
            draw.render(&v, &p)
        });
        assert!(front.iter().flatten().any(|p| p[0] > 0.1));
        for (a, b) in front.iter().flatten().zip(side.iter().flatten()) {
            for c in 0..4 {
                assert!((a[c] - b[c]).abs() < 0.002, "{pair:?}: {a:?} vs {b:?}");
            }
        }
    }
}

#[test]
fn object_direct_light_stays_finite_at_zero_and_opposition() {
    let mut draw = ObjectDraw::new();
    draw.flatten_frame();
    let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
    for pair in [(2000, 2000), (2012, 2017), (2022, 2031), (2025, 2034)] {
        let (v, p) = object_pair(pair);
        draw.vs[25] = [0.0, 0.0, 0.0, 1.0];
        for pixel in draw.render(&v, &p).iter().flatten() {
            assert_eq!(*pixel, [0.0, 0.0, 0.0, 1.0], "{pair:?}");
        }
        draw.vs[25] = [0.0, 0.0, 1.0, 1.0];
        let native = draw.render(NATIVE_SUN_VERTEX, NATIVE_SUN_LOD_PIXEL)[1][center];
        // The reflection half-vector vanishes at opposition. Neither side
        // of the normalization guard may flash or remove diffuse energy.
        for x in [-0.02, -0.005, 0.0, 0.005, 0.02] {
            draw.vs[16] = [x, 0.0, -99.5, 0.0];
            let pixel = draw.render(&v, &p)[1][center];
            for c in 0..4 {
                assert!(
                    (pixel[c] - native[c]).abs() < 0.002,
                    "{pair:?} eye={x}: {pixel:?} vs {native:?}"
                );
            }
        }
    }
}

#[test]
fn separate_highlights_stay_dark_at_zero_and_opposition() {
    let mut draw = specular_draw();
    draw.flatten_frame();
    let center = (TEST_SIZE * (TEST_SIZE / 2) + TEST_SIZE / 2) as usize;
    for (pair, origin) in [((2040, 2047), 0.0), ((2044, 2051), 0.5)] {
        let (v, p) = object_pair(pair);
        // A sun direction of zero and a point at the fragment both have
        // undefined directions. Neither can contribute a highlight.
        for offset in [0.0, 1.0] {
            draw.vs[25] = [0.0, 0.0, origin + offset, 5.0];
            for x in [-0.02, -0.005, 0.0, 0.005, 0.02] {
                draw.vs[16] = [x, 0.0, -99.5, 0.0];
                let pixel = draw.render(&v, &p)[1][center];
                assert!(
                    pixel.iter().all(|c| c.abs() < 0.002),
                    "{pair:?} eye={x}: {pixel:?}"
                );
            }
        }
    }
}

#[test]
fn object_approach_keeps_the_axial_view_on_a_rounded_surface() {
    let mut draw = ObjectDraw::convex_surface();
    draw.vs[25] = [0.0, 0.0, 1.0, 0.0];
    for pair in [(2000, 2000), (2012, 2017), (2022, 2031), (2025, 2034)] {
        let samples = draw.approach(pair);
        assert!(
            samples[0] > 0.1 && samples.iter().all(|x| (x - samples[0]).abs() <= 0.002),
            "axial approach {pair:?}: {samples:?}"
        );
    }
}

#[test]
fn object_point_lighting_stays_on_axis_across_the_distance_handoff() {
    let mut draw = ObjectDraw::convex_surface();
    draw.vs[26] = [0.0, 0.0, 4.5, 5.0];
    draw.ps[19] = draw.vs[26];
    draw.vs[17][2] = 2.0;
    draw.ps[2][3] = 2.0;
    let mut reference = None;
    for (pair, opt) in [
        ((2008, 2011), false),
        ((2016, 2023), false),
        ((2022, 2031), false),
        ((2025, 2034), false),
        ((2020, 2029), false),
        ((2023, 2032), true),
        ((2026, 2035), true),
    ] {
        draw.vs[16][3] = if opt { 1.0 } else { 0.0 };
        draw.vs[25][3] = if pair.0 == 2023 { 1.0 } else { 0.0 };
        draw.ps[3] = if opt { [1.0; 4] } else { [0.0; 4] };
        draw.ps[4] = if opt { [0.0, 0.0, 0.0, 60.0] } else { [1.0; 4] };
        let samples = draw.approach(pair);
        let baseline = *reference.get_or_insert(samples[0]);
        assert!(
            baseline > 0.1 && samples.iter().all(|x| (x - baseline).abs() <= 0.002),
            "point approach {pair:?}: {samples:?} versus {baseline}"
        );
    }
}
