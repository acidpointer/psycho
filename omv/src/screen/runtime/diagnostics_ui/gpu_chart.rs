//! Present completed GPU timings on a common scale in the workbench.

use crate::graphics_diagnostics::{GPU_CHART_SAMPLES, GpuChart, GpuPass};
use psycho_imgui::TimelineSeries;
use std::ffi::CStr;

const CHART_SCALES: [f32; 8] = [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0];
const PASS_COUNT: usize = GpuPass::ALL.len();

pub(super) fn draw(ui: &mut psycho_imgui::Ui<'_>, chart: GpuChart<'_>) {
    ui.spacing();
    ui.section_title(c"GPU TIME BY EFFECT");
    let history = match chart {
        GpuChart::History(history) => history,
        GpuChart::Waiting => {
            ui.text(c"Waiting for GPU samples...");
            return;
        }
        GpuChart::Unsupported => {
            ui.text(c"GPU timestamps unavailable on this device.");
            return;
        }
    };
    let Some(latest) = history.back() else {
        return;
    };
    let labels = GpuPass::ALL.map(series);
    let mut ages = [0; GPU_CHART_SAMPLES];
    let mut curves = [[f32::NAN; GPU_CHART_SAMPLES]; PASS_COUNT];
    let mut measured = [false; PASS_COUNT];
    let mut maximum = 1.0_f32;
    for (index, sample) in history.iter().enumerate() {
        ages[index] = latest.epoch.wrapping_sub(sample.epoch);
        for (pass, value) in sample.milliseconds.iter().enumerate() {
            if let Some(value) = value {
                maximum = maximum.max(*value);
                measured[pass] = true;
                curves[pass][index] = *value;
            }
        }
    }
    let scale = CHART_SCALES
        .into_iter()
        .find(|scale| maximum <= *scale)
        .unwrap_or(maximum.ceil());
    let count = history.len();
    let lines: [TimelineSeries<'_>; PASS_COUNT] = std::array::from_fn(|pass| TimelineSeries {
        label: labels[pass].0,
        samples: if measured[pass] {
            &curves[pass][..count]
        } else {
            &[]
        },
        color: labels[pass].1,
    });
    ui.timing_timeline(c"##gpu_time_history", &ages[..count], &lines, scale);
}

fn series(pass: GpuPass) -> (&'static CStr, [f32; 4]) {
    match pass {
        GpuPass::ShadowMaps => (c"Shadow maps", [0.72, 0.60, 0.97, 1.0]),
        GpuPass::ShadowComposite => (c"Shadow composition", [0.52, 0.48, 0.91, 1.0]),
        GpuPass::Atmosphere => (c"Atmosphere", [0.23, 0.80, 0.89, 1.0]),
        GpuPass::AmbientOcclusion => (c"Ambient occlusion", [0.25, 0.81, 0.60, 1.0]),
        GpuPass::DepthOfField => (c"Depth of field", [0.97, 0.60, 0.37, 1.0]),
        GpuPass::TemporalAa => (c"Temporal AA", [0.37, 0.64, 0.96, 1.0]),
        GpuPass::SpatialAa => (c"Spatial AA", [0.46, 0.78, 0.98, 1.0]),
        GpuPass::FinalColor => (c"Bloom and color grade", [0.92, 0.45, 0.65, 1.0]),
        GpuPass::Sunshafts => (c"Sunshafts", [0.96, 0.79, 0.34, 1.0]),
        GpuPass::MotionBlur => (c"Motion blur", [0.64, 0.82, 0.38, 1.0]),
        GpuPass::ExternalShaders => (c"External shaders", [0.72, 0.74, 0.79, 1.0]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graphics_diagnostics::GpuChartSample;
    use libpsycho::os::windows::{
        directx9::{D3DCLEAR_TARGET, D3DDEVTYPE_HAL, create_direct3d9},
        winapi::get_desktop_window,
    };
    use std::collections::VecDeque;

    #[test]
    fn gpu_chart_hover_identifies_the_effect_and_historical_sample() {
        use psycho_imgui::{Condition, test_support::TestContext};

        let mut context = TestContext::default();
        let history: VecDeque<_> = [1.0, 1.125, 1.0]
            .into_iter()
            .enumerate()
            .map(|(index, value)| {
                let mut milliseconds = [None; PASS_COUNT];
                milliseconds[GpuPass::Atmosphere as usize] = Some(value);
                milliseconds[GpuPass::AmbientOcclusion as usize] = Some(value);
                milliseconds[GpuPass::DepthOfField as usize] = Some(2.0);
                GpuChartSample {
                    epoch: index as u32 * 16,
                    milliseconds,
                }
            })
            .collect();
        let frame = |context: &mut TestContext| {
            {
                let mut ui = context.new_frame(640.0, 480.0);
                ui.capture_text();
                ui.set_next_window_pos(16.0, 16.0, Condition::Always);
                ui.set_next_window_size(540.0, 410.0, Condition::Always);
                let _window = ui.window(c"GPU time", None);
                draw(&mut ui, GpuChart::History(&history));
            }
            context.render();
        };
        frame(&mut context);
        assert!(
            !context
                .rendered_text()
                .to_string_lossy()
                .contains("1.125 ms")
        );

        let [x, y] = context.button_center(c"##gpu_time_history").unwrap();
        context.pointer(x + 17.0, y - 17.0, false);
        frame(&mut context);
        let hovered = context.rendered_text().to_string_lossy();
        assert!(hovered.contains("Atmosphere"), "{hovered}");
        assert!(hovered.contains("1.125 ms"), "{hovered}");
        assert!(hovered.contains("16 frames before latest"), "{hovered}");

        let [legend_x, legend_y] = context.button_center(c"Ambient occlusion").unwrap();
        context.pointer(legend_x, legend_y, true);
        frame(&mut context);
        context.pointer(legend_x, legend_y, false);
        frame(&mut context);
        context.pointer(x + 17.0, y - 17.0, false);
        frame(&mut context);
        let focused = context.rendered_text().to_string_lossy();
        assert!(focused.contains("Ambient occlusion"), "{focused}");
        assert!(focused.contains("1.125 ms"), "{focused}");
    }

    #[test]
    fn gpu_chart_raster_draws_distinct_lines_and_tracks_a_toggled_effect() {
        let _execution = crate::runtime::performance_tests::RUNTIME_EXECUTION
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let window = get_desktop_window().unwrap();
        let d3d = create_direct3d9().unwrap();
        let device_owner = d3d
            .create_windowed_device(window, 640, 480, D3DDEVTYPE_HAL)
            .unwrap();
        let device = device_owner.as_ref();
        let output = device.back_buffer(0, 0).unwrap();
        let desc = output.desc().unwrap();
        let readback = device
            .create_system_memory_surface(desc.Width, desc.Height, desc.Format)
            .unwrap();
        // The ImGui context and render calls remain on the thread owning the live device.
        let mut context =
            unsafe { psycho_imgui::Dx9Context::new(window, device.as_raw()) }.unwrap();
        let mut render = |atmosphere: [Option<f32>; 3]| {
            let mut values = [None; GpuPass::ALL.len()];
            values[GpuPass::DepthOfField as usize] = Some(2.0);
            let history: VecDeque<_> = atmosphere
                .into_iter()
                .enumerate()
                .map(|(index, duration)| {
                    let mut milliseconds = values;
                    milliseconds[GpuPass::Atmosphere as usize] = duration;
                    GpuChartSample {
                        epoch: index as u32 * 16,
                        milliseconds,
                    }
                })
                .collect();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, 0xff000000, 1.0, 0)
                .unwrap();
            device.begin_scene().unwrap();
            {
                let mut ui = context.new_frame(true);
                let always = psycho_imgui::Condition::Always;
                ui.set_next_window_pos(16.0, 16.0, always);
                ui.set_next_window_size(540.0, 410.0, always);
                let _window = ui.window(c"GPU time", None);
                draw(&mut ui, GpuChart::History(&history));
            }
            context.render();
            device.end_scene().unwrap();
            device.copy_render_target_data(&output, &readback).unwrap();
            let pixels = readback.read_rgba8().unwrap();
            let atmosphere_pixels = |left: usize, right: usize, top: usize, bottom: usize| {
                (top..bottom)
                    .map(|y| {
                        pixels[y * desc.Width as usize + left..y * desc.Width as usize + right]
                            .iter()
                            .filter(|p| p[0] < 0.30 && p[1] > 0.70 && p[2] > 0.82)
                            .count()
                    })
                    .sum::<usize>()
            };
            let dof_pixels = pixels
                .iter()
                .filter(|p| {
                    p[0] > 0.90 && (0.55..0.65).contains(&p[1]) && (0.32..0.42).contains(&p[2])
                })
                .count();
            // Exclude the legend and compare the left and right of the plot.
            (
                atmosphere_pixels(80, 270, 55, 130),
                atmosphere_pixels(360, 530, 55, 130),
                dof_pixels,
            )
        };
        let steady = render([Some(4.0); 3]);
        let toggled = render([Some(4.0), Some(4.0), None]);
        assert!(
            steady.0 > 100 && toggled.0 > 100,
            "older cyan samples disappeared: {steady:?} -> {toggled:?}"
        );
        assert!(
            steady.1 > toggled.1 + 100,
            "new cyan sample did not drop: {steady:?} -> {toggled:?}"
        );
        assert!(
            steady.2 > 100 && toggled.2 > 100,
            "orange history disappeared"
        );
    }
}
