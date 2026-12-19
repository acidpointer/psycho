#include <stdint.h>
#include <cfloat>
#include <cmath>
#include <cstdio>
#include <windows.h>
#include <d3d9.h>

#include "imgui.h"
#include "backends/imgui_impl_dx9.h"
#include "backends/imgui_impl_win32.h"

// Opt-in deck theme state (deck_widgets.cpp). Shared widgets such as the
// telemetry chart, splitter and timing timeline read the flag to match the
// theme. The accent ramp (full, mid, low) is the host's choice; amber until a
// host passes another. All of it resets whenever the owning context is
// destroyed. Every initializer is a constant expression, so none of this adds
// static-initialization work at DLL load.
static bool g_deck_theme = false;
static ImFont* g_deck_strong_font = nullptr;
#define PSYCHO_DECK_AMBER_FULL IM_COL32(242, 169, 59, 255)
#define PSYCHO_DECK_AMBER_MID IM_COL32(168, 118, 46, 255)
#define PSYCHO_DECK_AMBER_LOW IM_COL32(94, 71, 38, 255)
static ImU32 g_deck_accent[3] = {PSYCHO_DECK_AMBER_FULL, PSYCHO_DECK_AMBER_MID, PSYCHO_DECK_AMBER_LOW};

static void reset_deck_state() {
	g_deck_theme = false;
	g_deck_strong_font = nullptr;
	g_deck_accent[0] = PSYCHO_DECK_AMBER_FULL;
	g_deck_accent[1] = PSYCHO_DECK_AMBER_MID;
	g_deck_accent[2] = PSYCHO_DECK_AMBER_LOW;
}

// The deck color when the theme is active, otherwise the stock color.
static ImU32 deck_or(ImU32 deck, ImU32 stock) {
	return g_deck_theme ? deck : stock;
}

#ifdef PSYCHO_IMGUI_TEST_SUPPORT
#include "test_support.h"
#else
#define PSYCHO_IMGUI_RECORD(label) ((void)0)
#endif

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);

extern "C" {

struct PsychoImguiIoState {
	bool want_capture_mouse;
	bool want_capture_keyboard;
};

struct PsychoImguiTelemetryChart {
	const float* values;
	int32_t count;
	float scale_min;
	float scale_max;
	float width;
	float height;
	float warning_threshold;
	float critical_threshold;
	int32_t danger_below;
	float sample_interval_seconds;
	int32_t impulse_from_zero;
	int32_t color_by_threshold;
	float line_color[4];
	float fill_color[4];
	const char* warning_label;
	const char* critical_label;
	const char* value_suffix;
};

static HWND g_render_hwnd = nullptr;
static HWND g_foreground_hwnd = nullptr;
static volatile LONG g_pending_mouse_wheel_y = 0;
static volatile LONG g_pending_mouse_wheel_x = 0;

static const float k_mouse_wheel_delta = 120.0f;
static const char* k_precise_control_tooltip =
	"Drag for quick tuning. Ctrl-click the slider to type an exact value. "
	"Hold the -/+ buttons to repeat; hold Ctrl for a larger step.";

static bool is_mouse_button_down(int virtual_key) {
	return (::GetAsyncKeyState(virtual_key) & 0x8000) != 0;
}

static void poll_mouse_state(ImGuiIO& io) {
	// A windowed D3D target can be a child of the foreground game window.
	// Activation must therefore be checked against the top-level owner, while
	// cursor coordinates must still be projected into the render child used by
	// ImGui's display size.
	if (g_render_hwnd == nullptr ||
		g_foreground_hwnd == nullptr ||
		::GetForegroundWindow() != g_foreground_hwnd) {
		return;
	}

	POINT pos = {};
	if (::GetCursorPos(&pos) && ::ScreenToClient(g_render_hwnd, &pos)) {
		io.AddMousePosEvent(static_cast<float>(pos.x), static_cast<float>(pos.y));
	}

	io.AddMouseSourceEvent(ImGuiMouseSource_Mouse);
	io.AddMouseButtonEvent(0, is_mouse_button_down(VK_LBUTTON));
	io.AddMouseButtonEvent(1, is_mouse_button_down(VK_RBUTTON));
	io.AddMouseButtonEvent(2, is_mouse_button_down(VK_MBUTTON));
	io.AddMouseButtonEvent(3, is_mouse_button_down(VK_XBUTTON1));
	io.AddMouseButtonEvent(4, is_mouse_button_down(VK_XBUTTON2));
}

static void consume_queued_mouse_wheel(ImGuiIO& io) {
	LONG vertical = ::InterlockedExchange(&g_pending_mouse_wheel_y, 0);
	LONG horizontal = ::InterlockedExchange(&g_pending_mouse_wheel_x, 0);
	if (vertical != 0 || horizontal != 0) {
		io.AddMouseWheelEvent(
			static_cast<float>(horizontal) / k_mouse_wheel_delta,
			static_cast<float>(vertical) / k_mouse_wheel_delta);
	}
}

static void configure_font(ImGuiIO& io) {
	ImFontConfig font_config;
	font_config.SizePixels = 16.0f;
	font_config.OversampleH = 2;
	font_config.OversampleV = 1;
	io.Fonts->AddFontDefaultVector(&font_config);
}

static float clamp_float(float value, float min, float max) {
	if (value < min) {
		return min;
	}
	if (value > max) {
		return max;
	}
	return value;
}

static int32_t clamp_int(int32_t value, int32_t min, int32_t max) {
	if (value < min) {
		return min;
	}
	if (value > max) {
		return max;
	}
	return value;
}

static void precise_control_tooltip() {
	if (!ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort)) {
		return;
	}

	ImGui::BeginTooltip();
	ImGui::PushTextWrapPos(ImGui::GetFontSize() * 28.0f);
	ImGui::TextUnformatted(k_precise_control_tooltip);
	ImGui::PopTextWrapPos();
	ImGui::EndTooltip();
}

static void precise_control_label(const char* label, const char* range) {
	ImGui::AlignTextToFramePadding();
	ImGui::TextUnformatted(label);
	ImGui::SameLine();
	ImGui::TextDisabled("%s", range);
}

static float precise_control_slider_width() {
	const ImGuiStyle& style = ImGui::GetStyle();
	const float available = ImGui::GetContentRegionAvail().x;
	const float button_width = ImGui::GetFrameHeight();
	const float controls_width = (button_width + style.ItemSpacing.x) * 2.0f;
	const float slider_width = available - controls_width;
	return slider_width > 110.0f ? slider_width : 110.0f;
}

static void apply_psycho_style() {
	ImGui::StyleColorsDark();

	ImGuiStyle& style = ImGui::GetStyle();
	style.WindowPadding = ImVec2(16.0f, 14.0f);
	style.FramePadding = ImVec2(9.0f, 6.0f);
	style.ItemSpacing = ImVec2(9.0f, 8.0f);
	style.ItemInnerSpacing = ImVec2(7.0f, 5.0f);
	style.ScrollbarSize = 16.0f;
	style.GrabMinSize = 14.0f;
	style.WindowRounding = 8.0f;
	style.ChildRounding = 6.0f;
	style.FrameRounding = 5.0f;
	style.PopupRounding = 6.0f;
	style.ScrollbarRounding = 6.0f;
	style.GrabRounding = 5.0f;
	style.TabRounding = 5.0f;
	style.WindowBorderSize = 1.0f;
	style.ChildBorderSize = 1.0f;
	style.FrameBorderSize = 1.0f;
	style.DisabledAlpha = 0.58f;
	style.SeparatorTextBorderSize = 1.0f;
	style.SeparatorTextAlign = ImVec2(0.0f, 0.5f);
	style.SeparatorTextPadding = ImVec2(8.0f, 5.0f);
	style.WindowMenuButtonPosition = ImGuiDir_None;

	ImVec4* colors = style.Colors;
	colors[ImGuiCol_Text] = ImVec4(0.88f, 0.93f, 0.89f, 1.00f);
	colors[ImGuiCol_TextDisabled] = ImVec4(0.42f, 0.50f, 0.46f, 1.00f);
	colors[ImGuiCol_WindowBg] = ImVec4(0.025f, 0.033f, 0.031f, 0.98f);
	colors[ImGuiCol_ChildBg] = ImVec4(0.038f, 0.052f, 0.048f, 0.96f);
	colors[ImGuiCol_PopupBg] = ImVec4(0.030f, 0.045f, 0.041f, 0.99f);
	colors[ImGuiCol_Border] = ImVec4(0.16f, 0.34f, 0.29f, 0.86f);
	colors[ImGuiCol_BorderShadow] = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
	colors[ImGuiCol_FrameBg] = ImVec4(0.060f, 0.115f, 0.100f, 0.95f);
	colors[ImGuiCol_FrameBgHovered] = ImVec4(0.090f, 0.230f, 0.190f, 1.00f);
	colors[ImGuiCol_FrameBgActive] = ImVec4(0.110f, 0.350f, 0.275f, 1.00f);
	colors[ImGuiCol_InputTextCursor] = ImVec4(0.58f, 1.00f, 0.76f, 1.00f);
	colors[ImGuiCol_TitleBg] = ImVec4(0.035f, 0.075f, 0.064f, 1.00f);
	colors[ImGuiCol_TitleBgActive] = ImVec4(0.060f, 0.190f, 0.155f, 1.00f);
	colors[ImGuiCol_TitleBgCollapsed] = ImVec4(0.025f, 0.045f, 0.039f, 0.94f);
	colors[ImGuiCol_MenuBarBg] = ImVec4(0.040f, 0.085f, 0.072f, 1.00f);
	colors[ImGuiCol_ScrollbarBg] = ImVec4(0.015f, 0.025f, 0.023f, 0.80f);
	colors[ImGuiCol_ScrollbarGrab] = ImVec4(0.130f, 0.300f, 0.250f, 0.92f);
	colors[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.190f, 0.470f, 0.370f, 1.00f);
	colors[ImGuiCol_ScrollbarGrabActive] = ImVec4(0.240f, 0.620f, 0.460f, 1.00f);
	colors[ImGuiCol_CheckMark] = ImVec4(0.44f, 0.93f, 0.58f, 1.00f);
	colors[ImGuiCol_SliderGrab] = ImVec4(0.30f, 0.76f, 0.62f, 1.00f);
	colors[ImGuiCol_SliderGrabActive] = ImVec4(0.46f, 0.96f, 0.72f, 1.00f);
	colors[ImGuiCol_Button] = ImVec4(0.080f, 0.205f, 0.170f, 0.95f);
	colors[ImGuiCol_ButtonHovered] = ImVec4(0.115f, 0.355f, 0.275f, 1.00f);
	colors[ImGuiCol_ButtonActive] = ImVec4(0.120f, 0.500f, 0.355f, 1.00f);
	colors[ImGuiCol_Header] = ImVec4(0.075f, 0.185f, 0.155f, 0.84f);
	colors[ImGuiCol_HeaderHovered] = ImVec4(0.110f, 0.340f, 0.260f, 0.94f);
	colors[ImGuiCol_HeaderActive] = ImVec4(0.140f, 0.470f, 0.340f, 1.00f);
	colors[ImGuiCol_Tab] = ImVec4(0.055f, 0.135f, 0.115f, 0.96f);
	colors[ImGuiCol_TabHovered] = ImVec4(0.115f, 0.355f, 0.275f, 1.00f);
	colors[ImGuiCol_TabSelected] = ImVec4(0.090f, 0.270f, 0.210f, 1.00f);
	colors[ImGuiCol_TabSelectedOverline] = ImVec4(0.440f, 0.930f, 0.580f, 1.00f);
	colors[ImGuiCol_TabDimmed] = ImVec4(0.035f, 0.075f, 0.064f, 0.94f);
	colors[ImGuiCol_TabDimmedSelected] = ImVec4(0.065f, 0.180f, 0.145f, 1.00f);
	colors[ImGuiCol_TabDimmedSelectedOverline] = ImVec4(0.300f, 0.660f, 0.460f, 0.80f);
	colors[ImGuiCol_Separator] = ImVec4(0.230f, 0.480f, 0.380f, 0.78f);
	colors[ImGuiCol_SeparatorHovered] = ImVec4(0.380f, 0.720f, 0.520f, 0.90f);
	colors[ImGuiCol_SeparatorActive] = ImVec4(0.500f, 0.900f, 0.640f, 1.00f);
	colors[ImGuiCol_ResizeGrip] = ImVec4(0.240f, 0.570f, 0.430f, 0.38f);
	colors[ImGuiCol_ResizeGripHovered] = ImVec4(0.350f, 0.760f, 0.540f, 0.72f);
	colors[ImGuiCol_ResizeGripActive] = ImVec4(0.480f, 0.930f, 0.650f, 0.96f);
	colors[ImGuiCol_PlotLines] = ImVec4(0.93f, 0.67f, 0.25f, 1.00f);
	colors[ImGuiCol_PlotLinesHovered] = ImVec4(1.00f, 0.82f, 0.40f, 1.00f);
	colors[ImGuiCol_PlotHistogram] = ImVec4(0.92f, 0.66f, 0.26f, 1.00f);
	colors[ImGuiCol_PlotHistogramHovered] = ImVec4(1.00f, 0.78f, 0.32f, 1.00f);
	colors[ImGuiCol_TextSelectedBg] = ImVec4(0.18f, 0.62f, 0.44f, 0.42f);
	colors[ImGuiCol_NavCursor] = ImVec4(0.52f, 0.96f, 0.70f, 0.95f);
}

bool psycho_imgui_init_dx9(void* render_hwnd, void* foreground_hwnd, void* device) {
	if (render_hwnd == nullptr || foreground_hwnd == nullptr || device == nullptr) {
		return false;
	}

	IMGUI_CHECKVERSION();
	ImGui::CreateContext();

	ImGuiIO& io = ImGui::GetIO();
	io.IniFilename = nullptr;
	io.LogFilename = nullptr;
	io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
	io.ConfigWindowsResizeFromEdges = true;
	configure_font(io);
	apply_psycho_style();

	if (!ImGui_ImplWin32_Init(render_hwnd)) {
		ImGui::DestroyContext();
		return false;
	}

	if (!ImGui_ImplDX9_Init(static_cast<IDirect3DDevice9*>(device))) {
		ImGui_ImplWin32_Shutdown();
		ImGui::DestroyContext();
		return false;
	}

	g_render_hwnd = static_cast<HWND>(render_hwnd);
	g_foreground_hwnd = static_cast<HWND>(foreground_hwnd);
	return true;
}

void psycho_imgui_shutdown() {
	if (ImGui::GetCurrentContext() == nullptr) {
		return;
	}

	ImGui_ImplDX9_Shutdown();
	ImGui_ImplWin32_Shutdown();
	ImGui::DestroyContext();
	reset_deck_state();
	g_render_hwnd = nullptr;
	g_foreground_hwnd = nullptr;
}

void psycho_imgui_invalidate_device_objects() {
	if (ImGui::GetCurrentContext() != nullptr) {
		ImGui_ImplDX9_InvalidateDeviceObjects();
	}
}

bool psycho_imgui_create_device_objects() {
	if (ImGui::GetCurrentContext() == nullptr) {
		return false;
	}

	return ImGui_ImplDX9_CreateDeviceObjects();
}

void psycho_imgui_new_frame(bool menu_open) {
	ImGuiIO& io = ImGui::GetIO();
	io.MouseDrawCursor = menu_open;

	ImGui_ImplDX9_NewFrame();
	ImGui_ImplWin32_NewFrame();
	if (menu_open) {
		poll_mouse_state(io);
		consume_queued_mouse_wheel(io);
	}
	ImGui::NewFrame();
}

void psycho_imgui_render() {
	ImGui::Render();
	ImGui_ImplDX9_RenderDrawData(ImGui::GetDrawData());
}

intptr_t psycho_imgui_wndproc(void* hwnd, uint32_t msg, uintptr_t wparam, intptr_t lparam) {
	return ImGui_ImplWin32_WndProcHandler(
		static_cast<HWND>(hwnd),
		static_cast<UINT>(msg),
		static_cast<WPARAM>(wparam),
		static_cast<LPARAM>(lparam));
}

PsychoImguiIoState psycho_imgui_io_state() {
	PsychoImguiIoState state = {};
	if (ImGui::GetCurrentContext() == nullptr) {
		return state;
	}

	ImGuiIO& io = ImGui::GetIO();
	state.want_capture_mouse = io.WantCaptureMouse;
	state.want_capture_keyboard = io.WantCaptureKeyboard;
	return state;
}

// True while Dear ImGui has an active text field. Clients use this to decide
// whether a hotkey such as Esc should close an overlay or reach the editor.
bool psycho_imgui_want_text_input() {
	if (ImGui::GetCurrentContext() == nullptr) {
		return false;
	}
	return ImGui::GetIO().WantTextInput;
}

void psycho_imgui_queue_mouse_wheel_delta(int32_t vertical, int32_t horizontal) {
	if (vertical != 0) {
		::InterlockedExchangeAdd(&g_pending_mouse_wheel_y, static_cast<LONG>(vertical));
	}
	if (horizontal != 0) {
		::InterlockedExchangeAdd(&g_pending_mouse_wheel_x, static_cast<LONG>(horizontal));
	}
}

void psycho_imgui_set_next_window_size(float width, float height, int condition) {
	ImGui::SetNextWindowSize(ImVec2(width, height), static_cast<ImGuiCond>(condition));
}

void psycho_imgui_set_next_window_pos(float x, float y, int condition) {
	ImGui::SetNextWindowPos(ImVec2(x, y), static_cast<ImGuiCond>(condition));
}

void psycho_imgui_set_next_window_centered(
	float width_ratio,
	float height_ratio,
	float min_width,
	float min_height,
	float preferred_max_width,
	float preferred_max_height,
	int condition) {
	ImGuiViewport* viewport = ImGui::GetMainViewport();
	const float available_width = viewport->WorkSize.x > 32.0f ? viewport->WorkSize.x - 32.0f : 1.0f;
	const float available_height = viewport->WorkSize.y > 32.0f ? viewport->WorkSize.y - 32.0f : 1.0f;
	const float constrained_min_width = min_width < available_width ? min_width : available_width;
	const float constrained_min_height = min_height < available_height ? min_height : available_height;
	const float initial_max_width =
		clamp_float(preferred_max_width, constrained_min_width, available_width);
	const float initial_max_height =
		clamp_float(preferred_max_height, constrained_min_height, available_height);
	const float width = clamp_float(
		viewport->WorkSize.x * width_ratio,
		constrained_min_width,
		initial_max_width);
	const float height = clamp_float(
		viewport->WorkSize.y * height_ratio,
		constrained_min_height,
		initial_max_height);

	ImGui::SetNextWindowSizeConstraints(
		ImVec2(constrained_min_width, constrained_min_height),
		ImVec2(available_width, available_height));
	ImGui::SetNextWindowSize(ImVec2(width, height), static_cast<ImGuiCond>(condition));
	ImGui::SetNextWindowPos(
		viewport->GetWorkCenter(), static_cast<ImGuiCond>(condition), ImVec2(0.5f, 0.5f));
}

bool psycho_imgui_begin_window(const char* title, bool* open) {
	return ImGui::Begin(title, open);
}

void psycho_imgui_end_window() {
	ImGui::End();
}

bool psycho_imgui_begin_child(const char* id, float width, float height, bool border) {
	return ImGui::BeginChild(id, ImVec2(width, height), border);
}

bool psycho_imgui_begin_static_child(const char* id, float width, float height, bool border) {
	return ImGui::BeginChild(
		id,
		ImVec2(width, height),
		border,
		ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
}

bool psycho_imgui_begin_child_horizontal(const char* id, float width, float height, bool border) {
	return ImGui::BeginChild(
		id,
		ImVec2(width, height),
		border,
		ImGuiWindowFlags_HorizontalScrollbar);
}

void psycho_imgui_panel_background(float r, float g, float b, float a) {
	ImDrawList* draw_list = ImGui::GetWindowDrawList();
	const ImVec2 min = ImGui::GetWindowPos();
	const ImVec2 size = ImGui::GetWindowSize();
	const ImVec2 max(min.x + size.x, min.y + size.y);
	const ImU32 accent = ImGui::ColorConvertFloat4ToU32(ImVec4(
		clamp_float(r, 0.0f, 1.0f),
		clamp_float(g, 0.0f, 1.0f),
		clamp_float(b, 0.0f, 1.0f),
		clamp_float(a, 0.0f, 1.0f)));
	if (g_deck_theme) {
		// Deck card: flat panel and hairline; a visible accent becomes a
		// short status bar on the left edge.
		const float rounding = ImGui::GetStyle().ChildRounding;
		draw_list->AddRectFilled(min, max, IM_COL32(23, 25, 28, 255), rounding);
		if (a > 0.0f) {
			draw_list->AddRectFilled(
				ImVec2(min.x, min.y + 12.0f), ImVec2(min.x + 2.0f, max.y - 12.0f), accent, 1.0f);
		}
		return;
	}
	draw_list->AddRectFilledMultiColor(
		min,
		max,
		IM_COL32(8, 24, 27, 250),
		IM_COL32(13, 18, 31, 250),
		IM_COL32(5, 10, 17, 250),
		IM_COL32(4, 17, 18, 250));
	draw_list->AddLine(
		ImVec2(min.x + 1.0f, min.y + 1.0f),
		ImVec2(max.x - 1.0f, min.y + 1.0f),
		accent,
		2.0f);
	draw_list->AddRect(min, max, IM_COL32(73, 143, 126, 115), 4.0f, 0, 1.0f);
}

void psycho_imgui_end_child() {
	ImGui::EndChild();
}

bool psycho_imgui_begin_tab_bar(const char* id) {
	return ImGui::BeginTabBar(id);
}

void psycho_imgui_end_tab_bar() {
	ImGui::EndTabBar();
}

bool psycho_imgui_begin_tab_item(const char* label) {
	const bool visible = ImGui::BeginTabItem(label);
	PSYCHO_IMGUI_RECORD(label);
	return visible;
}

void psycho_imgui_end_tab_item() {
	ImGui::EndTabItem();
}

void psycho_imgui_text_unformatted(const char* text) {
	ImGui::TextUnformatted(text);
}

void psycho_imgui_text_wrapped(const char* text) {
	ImGui::TextWrapped("%s", text);
}

void psycho_imgui_text_colored(float r, float g, float b, float a, const char* text) {
	ImGui::TextColored(ImVec4(r, g, b, a), "%s", text);
}

void psycho_imgui_text_wrapped_colored(float r, float g, float b, float a, const char* text) {
	ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(r, g, b, a));
	ImGui::TextWrapped("%s", text);
	ImGui::PopStyleColor();
}

void psycho_imgui_label_value(
	const char* label,
	const char* value,
	float r,
	float g,
	float b,
	float a) {
	ImGui::BeginGroup();
	ImGui::TextDisabled("%s", label);
	ImGui::SameLine();
	const float value_width = ImGui::CalcTextSize(value).x;
	const float target_x = ImGui::GetCursorPosX() + ImGui::GetContentRegionAvail().x - value_width;
	if (target_x > ImGui::GetCursorPosX()) {
		ImGui::SetCursorPosX(target_x);
	}
	ImGui::TextColored(ImVec4(r, g, b, a), "%s", value);
	ImGui::EndGroup();
}

void psycho_imgui_hover_help(const char* text) {
	if (!ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal | ImGuiHoveredFlags_NoSharedDelay)) {
		return;
	}

	ImGui::BeginTooltip();
	ImGui::PushTextWrapPos(ImGui::GetFontSize() * 32.0f);
	ImGui::TextUnformatted(text);
	ImGui::PopTextWrapPos();
	ImGui::EndTooltip();
}

void psycho_imgui_separator() {
	ImGui::Separator();
}

void psycho_imgui_separator_text(const char* label) {
	ImGui::SeparatorText(label);
}

void psycho_imgui_spacing() {
	ImGui::Spacing();
}

bool psycho_imgui_checkbox(const char* label, bool* value) {
	const bool changed = ImGui::Checkbox(label, value);
	PSYCHO_IMGUI_RECORD(label);
	return changed;
}

bool psycho_imgui_radio_button(const char* label, bool active) {
	return ImGui::RadioButton(label, active);
}

bool psycho_imgui_radio_button_wrapped(const char* label, bool active, bool first_in_group) {
	if (!first_in_group) {
		const ImGuiStyle& style = ImGui::GetStyle();
		const ImVec2 label_size = ImGui::CalcTextSize(label, nullptr, true);
		const float radio_size = ImGui::GetFrameHeight();
		const float item_width = radio_size
			+ (label_size.x > 0.0f ? style.ItemInnerSpacing.x + label_size.x : 0.0f);
		const float content_right =
			ImGui::GetWindowPos().x + ImGui::GetWindowContentRegionMax().x;
		const float next_right =
			ImGui::GetItemRectMax().x + style.ItemSpacing.x + item_width;
		if (next_right <= content_right) {
			ImGui::SameLine();
		}
	}
	return ImGui::RadioButton(label, active);
}

float psycho_imgui_content_region_available_width() {
	return ImGui::GetContentRegionAvail().x;
}

float psycho_imgui_content_region_available_height() {
	return ImGui::GetContentRegionAvail().y;
}

bool psycho_imgui_vertical_splitter(
	const char* id,
	float* leading_width,
	float min_width,
	float max_width,
	float height) {
	if (id == nullptr || leading_width == nullptr || max_width < min_width) {
		return false;
	}

	const float splitter_width = 7.0f;
	const float splitter_height = height > 1.0f
		? height
		: ImGui::GetContentRegionAvail().y;
	const float before = *leading_width;
	ImGui::InvisibleButton(id, ImVec2(splitter_width, splitter_height));
	const bool hovered = ImGui::IsItemHovered();
	const bool active = ImGui::IsItemActive();
	if (hovered || active) {
		ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeEW);
	}
	if (active) {
		*leading_width = clamp_float(
			before + ImGui::GetIO().MouseDelta.x,
			min_width,
			max_width);
	}

	const ImVec2 min = ImGui::GetItemRectMin();
	const ImVec2 max = ImGui::GetItemRectMax();
	const float center = (min.x + max.x) * 0.5f;
	const ImU32 color = active
		? deck_or(g_deck_accent[0], IM_COL32(102, 235, 194, 230))
		: hovered
			? deck_or(IM_COL32(107, 105, 100, 255), IM_COL32(86, 203, 170, 190))
			: deck_or(IM_COL32(43, 46, 51, 255), IM_COL32(52, 104, 86, 105));
	ImGui::GetWindowDrawList()->AddLine(
		ImVec2(center, min.y + 3.0f),
		ImVec2(center, max.y - 3.0f),
		color,
		active ? 3.0f : 1.0f);
	return *leading_width != before;
}

float psycho_imgui_frame_rate() {
	return ImGui::GetIO().Framerate;
}

bool psycho_imgui_slider_float(const char* label, float* value, float min, float max) {
	return ImGui::SliderFloat(label, value, min, max, "%.7g");
}

bool psycho_imgui_slider_int(const char* label, int32_t* value, int32_t min, int32_t max) {
	return ImGui::SliderInt(label, value, min, max);
}

bool psycho_imgui_input_text(const char* label, char* buffer, size_t buffer_size) {
	if (label == nullptr || buffer == nullptr || buffer_size < 2) {
		return false;
	}
	const bool changed = ImGui::InputText(label, buffer, buffer_size);
	PSYCHO_IMGUI_RECORD(label);
	return changed;
}

bool psycho_imgui_input_text_multiline(
	const char* label,
	char* buffer,
	size_t buffer_size,
	float height) {
	if (label == nullptr || buffer == nullptr || buffer_size < 2) {
		return false;
	}
	const bool changed = ImGui::InputTextMultiline(
		label,
		buffer,
		buffer_size,
		ImVec2(-FLT_MIN, height > 0.0f ? height : ImGui::GetTextLineHeight() * 4.0f));
	PSYCHO_IMGUI_RECORD(label);
	return changed;
}

bool psycho_imgui_precise_float(
	const char* label,
	const char* id,
	float* value,
	float min,
	float max,
	float step,
	float fast_step,
	bool logarithmic) {
	if (label == nullptr || id == nullptr || value == nullptr || !std::isfinite(min)
		|| !std::isfinite(max) || min >= max || step <= 0.0f || fast_step < step) {
		return false;
	}

	if (!std::isfinite(*value)) {
		*value = min;
	}
	*value = clamp_float(*value, min, max);

	char range[128];
	std::snprintf(
		range, sizeof(range), "range %.7g - %.7g | +/- %.7g (Ctrl %.7g)",
		min, max, step, fast_step);
	precise_control_label(label, range);

	ImGui::PushID(id);
	ImGui::SetNextItemWidth(precise_control_slider_width());
	ImGuiSliderFlags flags = ImGuiSliderFlags_AlwaysClamp;
	if (logarithmic) {
		flags |= ImGuiSliderFlags_Logarithmic;
	}
	bool changed = ImGui::SliderFloat("##slider", value, min, max, "%.7g", flags);
	precise_control_tooltip();

	const float button_width = ImGui::GetFrameHeight();
	ImGui::PushButtonRepeat(true);
	ImGui::SameLine();
	if (ImGui::Button("-##decrement", ImVec2(button_width, 0.0f))) {
		const float amount = ImGui::GetIO().KeyCtrl ? fast_step : step;
		*value = clamp_float(*value - amount, min, max);
		changed = true;
	}
	precise_control_tooltip();
	ImGui::SameLine();
	if (ImGui::Button("+##increment", ImVec2(button_width, 0.0f))) {
		const float amount = ImGui::GetIO().KeyCtrl ? fast_step : step;
		*value = clamp_float(*value + amount, min, max);
		changed = true;
	}
	precise_control_tooltip();
	ImGui::PopButtonRepeat();

	const float clamped = std::isfinite(*value) ? clamp_float(*value, min, max) : min;
	if (clamped != *value) {
		*value = clamped;
		changed = true;
	}
	ImGui::PopID();
	return changed;
}

bool psycho_imgui_precise_int(
	const char* label,
	const char* id,
	int32_t* value,
	int32_t min,
	int32_t max,
	int32_t fast_step) {
	if (label == nullptr || id == nullptr || value == nullptr || min >= max || fast_step < 1) {
		return false;
	}

	*value = clamp_int(*value, min, max);
	char range[128];
	std::snprintf(
		range, sizeof(range), "range %d - %d | +/- 1 (Ctrl %d)", min, max, fast_step);
	precise_control_label(label, range);

	ImGui::PushID(id);
	ImGui::SetNextItemWidth(precise_control_slider_width());
	bool changed = ImGui::SliderInt(
		"##slider", value, min, max, "%d", ImGuiSliderFlags_AlwaysClamp);
	precise_control_tooltip();

	const float button_width = ImGui::GetFrameHeight();
	ImGui::PushButtonRepeat(true);
	ImGui::SameLine();
	if (ImGui::Button("-##decrement", ImVec2(button_width, 0.0f))) {
		const int32_t amount = ImGui::GetIO().KeyCtrl ? fast_step : 1;
		const int64_t next = static_cast<int64_t>(*value) - amount;
		*value = next < min ? min : static_cast<int32_t>(next);
		changed = true;
	}
	precise_control_tooltip();
	ImGui::SameLine();
	if (ImGui::Button("+##increment", ImVec2(button_width, 0.0f))) {
		const int32_t amount = ImGui::GetIO().KeyCtrl ? fast_step : 1;
		const int64_t next = static_cast<int64_t>(*value) + amount;
		*value = next > max ? max : static_cast<int32_t>(next);
		changed = true;
	}
	precise_control_tooltip();
	ImGui::PopButtonRepeat();

	const int32_t clamped = clamp_int(*value, min, max);
	if (clamped != *value) {
		*value = clamped;
		changed = true;
	}
	ImGui::PopID();
	return changed;
}

bool psycho_imgui_selectable(const char* label, bool selected) {
	const bool pressed = ImGui::Selectable(label, selected);
	PSYCHO_IMGUI_RECORD(label);
	return pressed;
}

bool psycho_imgui_begin_combo(const char* label, const char* preview) {
	return ImGui::BeginCombo(label, preview);
}

void psycho_imgui_end_combo() {
	ImGui::EndCombo();
}

bool psycho_imgui_button(const char* label) {
	const bool pressed = ImGui::Button(label);
	PSYCHO_IMGUI_RECORD(label);
	return pressed;
}

bool psycho_imgui_button_colored(
	const char* label,
	float r, float g, float b, float a,
	float hovered_r, float hovered_g, float hovered_b, float hovered_a,
	float active_r, float active_g, float active_b, float active_a) {
	ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(r, g, b, a));
	ImGui::PushStyleColor(
		ImGuiCol_ButtonHovered,
		ImVec4(hovered_r, hovered_g, hovered_b, hovered_a));
	ImGui::PushStyleColor(
		ImGuiCol_ButtonActive,
		ImVec4(active_r, active_g, active_b, active_a));
	const bool pressed = ImGui::Button(label);
	PSYCHO_IMGUI_RECORD(label);
	ImGui::PopStyleColor(3);
	return pressed;
}

void psycho_imgui_progress_bar(float fraction, float width, float height, const char* overlay) {
	ImGui::ProgressBar(fraction, ImVec2(width, height), overlay);
}

void psycho_imgui_plot_lines(
	const char* label,
	const float* values,
	int32_t count,
	float scale_min,
	float scale_max,
	float width,
	float height) {
	if (values == nullptr || count <= 0) {
		return;
	}

	ImGui::PlotLines(label, values, count, 0, nullptr, scale_min, scale_max, ImVec2(width, height));
}

static ImU32 telemetry_color(const float color[4]) {
	return ImGui::ColorConvertFloat4ToU32(ImVec4(color[0], color[1], color[2], color[3]));
}

static ImU32 telemetry_frame_time_color(
	float value,
	float warning_threshold,
	float critical_threshold,
	uint8_t alpha,
	ImU32 fallback) {
	if (!std::isfinite(warning_threshold) || !std::isfinite(critical_threshold)) {
		return fallback;
	}
	// Deck status colors: error, caution and good.
	if (value > critical_threshold) {
		return deck_or(IM_COL32(217, 64, 63, alpha), IM_COL32(255, 82, 76, alpha));
	}
	if (value > warning_threshold) {
		return deck_or(IM_COL32(238, 138, 87, alpha), IM_COL32(255, 185, 72, alpha));
	}
	return deck_or(IM_COL32(63, 181, 111, alpha), IM_COL32(75, 232, 184, alpha));
}

static float telemetry_y(float value, float scale_min, float scale_max, float top, float bottom) {
	const float normalized = clamp_float((value - scale_min) / (scale_max - scale_min), 0.0f, 1.0f);
	return bottom - normalized * (bottom - top);
}

struct PsychoImguiTimelineSeries {
	const char* label;
	const float* samples; // Null until this effect has drawn in the visible history.
	float color[4];
};

struct TimelinePlot {
	ImVec2 min;
	ImVec2 max;
	const uint32_t* ages;
	int32_t count;
	float span;
	float scale;

	float x(int32_t index) const {
		return max.x - (max.x - min.x) * (static_cast<float>(ages[index]) / span);
	}

	ImVec2 point(const float* samples, int32_t index) const {
		const float ms = std::isfinite(samples[index]) ? samples[index] : 0.0f;
		return ImVec2(x(index), telemetry_y(ms, 0.0f, scale, min.y, max.y));
	}
};

struct TimelineSegment {
	ImVec2 from;
	ImVec2 to;
	float tangent_start;
	float tangent_end;
	int steps;

	ImVec2 point(float t) const {
		const float delta = to.y - from.y;
		// A monotone Hermite curve passes through each sample and keeps extrema.
		const float y = from.y + t * (tangent_start + t *
			(3.0f * delta - 2.0f * tangent_start - tangent_end +
				t * (tangent_start + tangent_end - 2.0f * delta)));
		return ImVec2(from.x + t * (to.x - from.x), y);
	}
};

static float timeline_slope(ImVec2 from, ImVec2 to) {
	const float width = to.x - from.x;
	return width > 0.0f ? (to.y - from.y) / width : 0.0f;
}

static float timeline_tangent(float left, float right) {
	if (left == 0.0f || right == 0.0f || (left < 0.0f) != (right < 0.0f)) {
		return 0.0f;
	}
	return 2.0f * left * right / (left + right);
}

static TimelineSegment timeline_segment(const TimelinePlot& plot, const float* samples, int32_t end) {
	const ImVec2 from = plot.point(samples, end - 1);
	const ImVec2 to = plot.point(samples, end);
	const float width = to.x - from.x;
	const float slope = timeline_slope(from, to);
	const float left = end > 1 ? timeline_slope(plot.point(samples, end - 2), from) : slope;
	const float right = end + 1 < plot.count ? timeline_slope(to, plot.point(samples, end + 1)) : slope;
	const float start = timeline_tangent(left, slope) * width;
	const float finish = timeline_tangent(slope, right) * width;
	const float delta = to.y - from.y;
	// Reuse straight segments within subpixel error and cap curved tessellation.
	const bool straight = std::fabs(delta - start) < 1.0f && std::fabs(delta - finish) < 1.0f;
	const int steps = straight || width <= 0.0f
		? 1
		: static_cast<int>(clamp_float(std::ceil(width / 4.0f), 2.0f, 8.0f));
	return {from, to, start, finish, steps};
}

static void draw_timeline_curve(ImDrawList* draw, const TimelinePlot& plot,
	const PsychoImguiTimelineSeries& series, bool emphasized, bool muted) {
	const float* samples = series.samples;
	const ImU32 color = ImGui::GetColorU32(
		ImVec4(series.color[0], series.color[1], series.color[2],
			series.color[3] * (muted ? 0.21f : 1.0f)));
	if (plot.count > 1) {
		draw->PathLineTo(plot.point(samples, 0));
		for (int32_t end = 1; end < plot.count; ++end) {
			const TimelineSegment segment = timeline_segment(plot, samples, end);
			for (int step = 1; step < segment.steps; ++step) {
				draw->PathLineTo(segment.point(static_cast<float>(step) / segment.steps));
			}
			draw->PathLineTo(segment.to);
		}
		draw->PathStroke(color, emphasized ? 3.0f : 2.0f);
	}
	if (std::isfinite(samples[plot.count - 1]) || emphasized) {
		draw->AddCircleFilled(plot.point(samples, plot.count - 1), emphasized ? 3.5f : 2.5f, color);
	}
}

static void timeline_value(char (&value)[64], float ms) {
	if (std::isfinite(ms)) {
		std::snprintf(value, sizeof(value), "%.3f ms", ms);
	} else {
		std::snprintf(value, sizeof(value), "No draw");
	}
}

static int32_t draw_timeline_legend(const PsychoImguiTimelineSeries* series, int32_t lines,
	int32_t latest, float width, float unit, float scale, int32_t& pinned) {
	const float gap = ImGui::GetStyle().ItemSpacing.x;
	const float padding = unit * 0.7f;
	const float inset = unit * 2.0f;
	float label_width_max = 0.0f;
	for (int32_t line = 0; line < lines; ++line) {
		label_width_max = std::fmax(label_width_max, ImGui::CalcTextSize(series[line].label).x);
	}
	char scale_value[64];
	timeline_value(scale_value, std::fmax(scale, 999.0f));
	const float min_width = label_width_max + ImGui::CalcTextSize(scale_value).x + inset + padding * 2.0f;
	const int columns = static_cast<int>(clamp_float(std::floor((width + gap) / (min_width + gap)), 1.0f, 4.0f));
	const float cell_width = std::floor((width - gap * (columns - 1)) / columns);
	const bool stack = cell_width < min_width;
	int32_t hovered_line = -1;
	for (int32_t line = 0; line < lines; ++line) {
		const auto& entry = series[line];
		const bool available = entry.samples != nullptr;
		const float label_width = cell_width - inset - padding;
		const float label_height = stack ? ImGui::CalcTextSize(entry.label, nullptr, false, label_width).y : unit;
		if (line % columns != 0) {
			ImGui::SameLine(0.0f, gap);
		}
		if (!available) {
			ImGui::BeginDisabled();
		}
		if (ImGui::InvisibleButton(entry.label, ImVec2(cell_width, padding * 2.0f + label_height + (stack ? unit : 0.0f)),
			ImGuiButtonFlags_EnableNav)) {
			pinned = pinned == line ? -1 : line;
		}
		PSYCHO_IMGUI_RECORD(entry.label);
		if (ImGui::IsItemVisible()) {
			const ImVec2 min = ImGui::GetItemRectMin();
			const ImVec2 max = ImGui::GetItemRectMax();
			const bool hovered = ImGui::IsItemHovered();
			const bool focused = ImGui::IsItemFocused();
			const bool active = hovered || focused || pinned == line;
			if (hovered) {
				hovered_line = line;
				ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
				ImGui::SetItemTooltip(pinned == line ? "Click to clear focus" : "Click to focus");
			}
			ImDrawList* draw = ImGui::GetWindowDrawList();
			const ImU32 accent = telemetry_color(entry.color);
			draw->AddRectFilled(min, max,
				active ? deck_or(IM_COL32(31, 34, 38, 255), IM_COL32(23, 48, 46, 255))
					   : deck_or(IM_COL32(23, 25, 28, 255), IM_COL32(15, 28, 29, 255)),
				6.0f);
			draw->AddRect(min, max, active ? accent : deck_or(IM_COL32(43, 46, 51, 255), IM_COL32(38, 60, 59, 255)), 6.0f);
			const float y = min.y + padding;
			const float swatch_y = y + unit * 0.5f;
			draw->AddLine(ImVec2(min.x + padding, swatch_y), ImVec2(min.x + inset - padding * 0.55f, swatch_y),
				available ? accent : deck_or(IM_COL32(107, 105, 100, 255), IM_COL32(98, 125, 123, 255)),
				active ? 3.0f : 2.0f);
			draw->AddText(ImGui::GetFont(), unit, ImVec2(min.x + inset, y),
				available ? deck_or(IM_COL32(236, 232, 225, 255), IM_COL32(220, 236, 234, 255))
						  : deck_or(IM_COL32(160, 156, 149, 255), IM_COL32(156, 181, 178, 255)),
				entry.label, nullptr, stack ? label_width : 0.0f);
			char value[64];
			const float ms = available ? entry.samples[latest] : NAN;
			timeline_value(value, ms);
			const float value_x = stack ? min.x + inset : max.x - padding - ImGui::CalcTextSize(value).x;
			draw->AddText(ImVec2(value_x, stack ? y + label_height : y),
				std::isfinite(ms) ? deck_or(IM_COL32(236, 232, 225, 255), IM_COL32(237, 248, 245, 255))
								  : deck_or(IM_COL32(160, 156, 149, 255), IM_COL32(154, 178, 174, 255)),
				value);
		}
		if (!available) {
			ImGui::EndDisabled();
		}
	}
	return hovered_line;
}

static int32_t timeline_hover(const TimelinePlot& plot, const PsychoImguiTimelineSeries* series,
	int32_t lines, int32_t pinned, ImVec2 mouse, float radius, int32_t& sample) {
	if (mouse.x < plot.x(0) - radius || mouse.x > plot.max.x + radius ||
		mouse.y < plot.min.y - radius || mouse.y > plot.max.y + radius) {
		return -1;
	}

	int32_t end = 0;
	while (end + 1 < plot.count && plot.x(end) < mouse.x) {
		++end;
	}
	sample = end;
	if (end > 0 && mouse.x - plot.x(end - 1) < plot.x(end) - mouse.x) {
		sample = end - 1;
	}
	int32_t nearest = -1;
	float distance = radius;
	for (int32_t line = 0; line < lines; ++line) {
		const float* samples = series[line].samples;
		if (!samples) {
			continue;
		}
		float y = plot.point(samples, end).y;
		if (end > 0) {
			const TimelineSegment segment = timeline_segment(plot, samples, end);
			const float width = segment.to.x - segment.from.x;
			if (width > 0.0f) {
				// Hit-test the same sampled curve that the draw list renders.
				const float t = clamp_float((mouse.x - segment.from.x) / width, 0.0f, 1.0f);
				const float step = t * segment.steps;
				const int before = static_cast<int>(clamp_float(std::floor(step), 0.0f, segment.steps - 1.0f));
				const float a = segment.point(static_cast<float>(before) / segment.steps).y;
				const float b = segment.point(static_cast<float>(before + 1) / segment.steps).y;
				y = a + (b - a) * (step - before);
			}
		}
		const float delta = std::fabs(y - mouse.y);
		// Prefer the pinned effect when two strokes are only a few pixels apart.
		const float score = delta - (line == pinned ? radius * 0.35f : 0.0f);
		if (delta <= radius && score < distance) {
			distance = score;
			nearest = line;
		}
	}
	return nearest;
}

void psycho_imgui_timing_timeline(
	const char* id, const uint32_t* ages, int32_t count,
	const PsychoImguiTimelineSeries* series, int32_t lines, float scale) {
	const float width = ImGui::GetContentRegionAvail().x;
	const float unit = ImGui::GetFontSize();
	if (width < unit * 8.0f || count <= 0 || lines <= 0) {
		return;
	}
	ImGui::InvisibleButton(id, ImVec2(width, std::fmax(208.0f, unit * 14.0f)));
	PSYCHO_IMGUI_RECORD(id);
	const bool visible = ImGui::IsItemVisible();
	const bool plot_hovered = ImGui::IsItemHovered();
	const ImVec2 frame_min = ImGui::GetItemRectMin();
	const ImVec2 frame_max = ImGui::GetItemRectMax();
	ImGui::PushID(id);
	ImGuiStorage* storage = ImGui::GetStateStorage();
	const ImGuiID focus_id = ImGui::GetID("focused_effect");
	const int32_t previous = storage->GetInt(focus_id, -1);
	int32_t pinned = previous;
	if (pinned >= lines || (pinned >= 0 && !series[pinned].samples)) {
		pinned = -1;
	}
	const int32_t legend_hover = draw_timeline_legend(series, lines, count - 1, width, unit, scale, pinned);
	if (pinned != previous) {
		storage->SetInt(focus_id, pinned);
	}
	ImGui::PopID();
	if (!visible) {
		return;
	}

	const uint32_t span = ages[0] < 32 ? 32 : ages[0];
	const float inset = unit * 1.0f;
	float gutter = 0.0f;
	for (int tick = 0; tick <= 4; ++tick) {
		char label[24];
		std::snprintf(label, sizeof(label), "%.3g ms", scale * (static_cast<float>(tick) / 4.0f));
		gutter = std::fmax(gutter, ImGui::CalcTextSize(label).x);
	}
	const TimelinePlot plot = {
		ImVec2(frame_min.x + inset + gutter + unit * 0.8f, frame_min.y + inset),
		ImVec2(frame_max.x - inset, frame_max.y - unit * 2.3f),
		ages, count, static_cast<float>(span), scale,
	};
	if (plot.max.x <= plot.min.x) {
		return;
	}

	ImDrawList* draw = ImGui::GetWindowDrawList();
	draw->AddRectFilled(frame_min, frame_max, deck_or(IM_COL32(20, 22, 25, 255), IM_COL32(10, 22, 25, 255)), 8.0f);
	draw->AddRect(frame_min, frame_max, deck_or(IM_COL32(43, 46, 51, 255), IM_COL32(42, 74, 73, 255)), 8.0f);
	const ImU32 text = deck_or(IM_COL32(107, 105, 100, 255), IM_COL32(163, 190, 186, 255));
	for (int tick = 0; tick <= 4; ++tick) {
		const float fraction = static_cast<float>(tick) / 4.0f;
		const float y = plot.max.y - (plot.max.y - plot.min.y) * fraction;
		draw->AddLine(ImVec2(plot.min.x, y), ImVec2(plot.max.x, y), deck_or(IM_COL32(43, 46, 51, 255), IM_COL32(61, 97, 94, 95)));
		char label[24];
		std::snprintf(label, sizeof(label), "%.3g ms", scale * fraction);
		draw->AddText(ImVec2(plot.min.x - unit * 0.8f - ImGui::CalcTextSize(label).x, y - unit * 0.5f), text, label);
		const float x = plot.min.x + (plot.max.x - plot.min.x) * fraction;
		draw->AddLine(ImVec2(x, plot.min.y), ImVec2(x, plot.max.y), deck_or(IM_COL32(43, 46, 51, 120), IM_COL32(61, 97, 94, 58)));
	}
	const float axis_y = plot.max.y + unit * 0.7f;
	const float latest_x = plot.max.x - ImGui::CalcTextSize("Latest").x;
	char earlier[32];
	std::snprintf(earlier, sizeof(earlier), "-%u frames", span);
	if (plot.min.x + ImGui::CalcTextSize(earlier).x + inset < latest_x) {
		draw->AddText(ImVec2(plot.min.x, axis_y), text, earlier);
	}
	draw->AddText(ImVec2(latest_x, axis_y), text, "Latest");

	int32_t sample = count - 1;
	const int32_t hovered = plot_hovered
		? timeline_hover(plot, series, lines, pinned, ImGui::GetMousePos(), unit * 0.65f, sample) : -1;
	const int32_t active = hovered >= 0 ? hovered : (legend_hover >= 0 ? legend_hover : pinned);
	draw->PushClipRect(ImVec2(plot.min.x - 5.0f, plot.min.y - 5.0f),
		ImVec2(plot.max.x + 5.0f, plot.max.y + 5.0f), true);
	for (int32_t line = 0; line < lines; ++line) {
		if (line != active && series[line].samples) {
			draw_timeline_curve(draw, plot, series[line], false, active >= 0);
		}
	}
	if (active >= 0) {
		const auto& entry = series[active];
		draw_timeline_curve(draw, plot, entry, true, false);
		if (hovered >= 0) {
			const ImVec2 point = plot.point(entry.samples, sample);
			draw->AddLine(ImVec2(point.x, plot.min.y), ImVec2(point.x, plot.max.y),
				deck_or(IM_COL32(236, 232, 225, 70), IM_COL32(178, 218, 212, 120)));
			draw->AddCircleFilled(point, 5.0f, deck_or(IM_COL32(20, 22, 25, 255), IM_COL32(10, 22, 25, 255)));
			draw->AddCircle(point, 4.0f, telemetry_color(entry.color), 0, 2.0f);
		}
	}
	draw->PopClipRect();

	if (hovered >= 0 && ImGui::BeginTooltip()) {
		const auto& entry = series[hovered];
		char value[64];
		timeline_value(value, entry.samples[sample]);
		ImGui::TextUnformatted(entry.label);
		ImGui::TextColored(ImVec4(entry.color[0], entry.color[1], entry.color[2], 1.0f), "%s", value);
		ImGui::SameLine();
		if (ages[sample] == 0) {
			ImGui::TextDisabled("Latest sample");
		} else {
			ImGui::TextDisabled("%u %s before latest", ages[sample], ages[sample] == 1 ? "frame" : "frames");
		}
		ImGui::EndTooltip();
	}
}

static void telemetry_dashed_line(
	ImDrawList* draw_list,
	float left,
	float right,
	float y,
	ImU32 color) {
	const float dash = 5.0f;
	const float gap = 4.0f;
	for (float x = left; x < right; x += dash + gap) {
		const float end = x + dash < right ? x + dash : right;
		draw_list->AddLine(ImVec2(x, y), ImVec2(end, y), color, 1.0f);
	}
}

static void telemetry_threshold_label(
	ImDrawList* draw_list,
	const char* label,
	float right,
	float y,
	ImU32 color) {
	if (label == nullptr || label[0] == '\0') {
		return;
	}

	const ImVec2 size = ImGui::CalcTextSize(label);
	const ImVec2 text_pos(right - size.x - 4.0f, y - size.y - 2.0f);
	draw_list->AddRectFilled(
		ImVec2(text_pos.x - 3.0f, text_pos.y - 1.0f),
		ImVec2(text_pos.x + size.x + 3.0f, text_pos.y + size.y + 1.0f),
		deck_or(IM_COL32(20, 22, 25, 230), IM_COL32(8, 13, 12, 218)),
		3.0f);
	draw_list->AddText(text_pos, color, label);
}

void psycho_imgui_telemetry_chart(const char* id, const PsychoImguiTelemetryChart* chart) {
	if (id == nullptr || chart == nullptr || chart->values == nullptr || chart->count <= 0) {
		return;
	}

	const float width = chart->width > 0.0f
		? chart->width
		: ImGui::GetContentRegionAvail().x;
	const float height = chart->height > 0.0f ? chart->height : 112.0f;
	if (width <= 1.0f || height <= 1.0f || chart->scale_max <= chart->scale_min) {
		return;
	}

	ImGui::InvisibleButton(id, ImVec2(width, height));
	const ImVec2 frame_min = ImGui::GetItemRectMin();
	const ImVec2 frame_max = ImGui::GetItemRectMax();
	const ImVec2 plot_min(frame_min.x + 9.0f, frame_min.y + 8.0f);
	const ImVec2 plot_max(frame_max.x - 9.0f, frame_max.y - 23.0f);
	ImDrawList* draw_list = ImGui::GetWindowDrawList();

	if (g_deck_theme) {
		// The deck places charts inside a card: no frame of their own.
		draw_list->AddRectFilled(frame_min, frame_max, IM_COL32(20, 22, 25, 255), 6.0f);
	} else {
		draw_list->AddRectFilledMultiColor(
			frame_min,
			frame_max,
			IM_COL32(7, 20, 22, 248),
			IM_COL32(10, 15, 27, 248),
			IM_COL32(4, 9, 15, 248),
			IM_COL32(4, 15, 15, 248));
		draw_list->AddRect(frame_min, frame_max, IM_COL32(53, 134, 113, 185), 5.0f, 0, 1.0f);
		draw_list->AddRect(
			ImVec2(frame_min.x + 1.0f, frame_min.y + 1.0f),
			ImVec2(frame_max.x - 1.0f, frame_max.y - 1.0f),
			IM_COL32(80, 217, 175, 35),
			4.0f,
			0,
			1.0f);
	}

	const float elapsed_seconds = static_cast<float>(chart->count - 1)
		* chart->sample_interval_seconds;
	const bool frame_timeline = chart->sample_interval_seconds <= 0.0f;
	char elapsed_label[32] = {};
	if (frame_timeline) {
		std::snprintf(
			elapsed_label,
			sizeof(elapsed_label),
			"%d FRAMES AGO",
			chart->count - 1);
	} else if (elapsed_seconds >= 60.0f) {
		std::snprintf(
			elapsed_label,
			sizeof(elapsed_label),
			"%d MIN AGO",
			static_cast<int32_t>((elapsed_seconds + 30.0f) / 60.0f));
	} else {
		std::snprintf(
			elapsed_label,
			sizeof(elapsed_label),
			"%d SEC AGO",
			static_cast<int32_t>(elapsed_seconds + 0.5f));
	}
	const ImU32 axis_color = g_deck_theme ? IM_COL32(107, 105, 100, 255) : IM_COL32(115, 144, 132, 170);
	const ImVec2 elapsed_size = ImGui::CalcTextSize(elapsed_label);
	const ImVec2 now_size = ImGui::CalcTextSize("NOW");
	const float axis_y = frame_max.y - elapsed_size.y - 3.0f;
	draw_list->AddText(ImVec2(plot_min.x, axis_y), axis_color, elapsed_label);
	draw_list->AddText(ImVec2(plot_max.x - now_size.x, axis_y), axis_color, "NOW");

	for (int32_t row = 1; row < 4; ++row) {
		const float y = plot_min.y + (plot_max.y - plot_min.y) * static_cast<float>(row) / 4.0f;
		draw_list->AddLine(
			ImVec2(plot_min.x, y),
			ImVec2(plot_max.x, y),
			g_deck_theme ? IM_COL32(43, 46, 51, 255) : IM_COL32(75, 111, 98, 34));
	}
	for (int32_t column = 1; column < 6; ++column) {
		const float x = plot_min.x
			+ (plot_max.x - plot_min.x) * static_cast<float>(column) / 6.0f;
		draw_list->AddLine(
			ImVec2(x, plot_min.y),
			ImVec2(x, plot_max.y),
			g_deck_theme ? IM_COL32(43, 46, 51, 120) : IM_COL32(75, 111, 98, 24));
	}

	const bool has_warning = std::isfinite(chart->warning_threshold);
	const bool has_critical = std::isfinite(chart->critical_threshold);
	const float warning_y = has_warning
		? telemetry_y(
			chart->warning_threshold,
			chart->scale_min,
			chart->scale_max,
			plot_min.y,
			plot_max.y)
		: plot_max.y;
	const float critical_y = has_critical
		? telemetry_y(
			chart->critical_threshold,
			chart->scale_min,
			chart->scale_max,
			plot_min.y,
			plot_max.y)
		: plot_max.y;

	if (has_warning && has_critical) {
		if (chart->danger_below != 0) {
			draw_list->AddRectFilled(
				ImVec2(plot_min.x, warning_y),
				ImVec2(plot_max.x, critical_y),
				IM_COL32(255, 174, 54, 18));
			draw_list->AddRectFilled(
				ImVec2(plot_min.x, critical_y),
				plot_max,
				IM_COL32(255, 68, 63, 22));
		} else {
			draw_list->AddRectFilled(
				ImVec2(plot_min.x, critical_y),
				ImVec2(plot_max.x, warning_y),
				IM_COL32(255, 174, 54, 18));
			draw_list->AddRectFilled(
				plot_min,
				ImVec2(plot_max.x, critical_y),
				IM_COL32(255, 68, 63, 22));
		}
	}

	if (has_warning) {
		telemetry_dashed_line(
			draw_list,
			plot_min.x,
			plot_max.x,
			warning_y,
			IM_COL32(255, 181, 69, 130));
		telemetry_threshold_label(
			draw_list,
			chart->warning_label,
			plot_max.x,
			warning_y,
			IM_COL32(255, 191, 90, 220));
	}
	if (has_critical) {
		telemetry_dashed_line(
			draw_list,
			plot_min.x,
			plot_max.x,
			critical_y,
			IM_COL32(255, 83, 78, 145));
		telemetry_threshold_label(
			draw_list,
			chart->critical_label,
			plot_max.x,
			critical_y,
			IM_COL32(255, 108, 103, 230));
	}

	const ImU32 line_color = telemetry_color(chart->line_color);
	const ImU32 fill_color = telemetry_color(chart->fill_color);
	const float denominator = static_cast<float>(chart->count > 1 ? chart->count - 1 : 1);
	if (chart->impulse_from_zero != 0) {
		const float zero_y = telemetry_y(
			0.0f,
			chart->scale_min,
			chart->scale_max,
			plot_min.y,
			plot_max.y);
		for (int32_t index = 0; index < chart->count; ++index) {
			if (std::fabs(chart->values[index]) <= 0.0001f) {
				continue;
			}
			const float x = plot_min.x
				+ (plot_max.x - plot_min.x) * static_cast<float>(index) / denominator;
			const float y = telemetry_y(
				chart->values[index],
				chart->scale_min,
				chart->scale_max,
				plot_min.y,
				plot_max.y);
			draw_list->AddLine(ImVec2(x, zero_y), ImVec2(x, y), line_color, 2.0f);
			draw_list->AddCircleFilled(ImVec2(x, y), 2.4f, line_color);
		}
	} else {
		for (int32_t index = 1; index < chart->count; ++index) {
			const float x0 = plot_min.x
				+ (plot_max.x - plot_min.x) * static_cast<float>(index - 1) / denominator;
			const float x1 = plot_min.x
				+ (plot_max.x - plot_min.x) * static_cast<float>(index) / denominator;
			const float y0 = telemetry_y(
				chart->values[index - 1],
				chart->scale_min,
				chart->scale_max,
				plot_min.y,
				plot_max.y);
			const float y1 = telemetry_y(
				chart->values[index],
				chart->scale_min,
				chart->scale_max,
				plot_min.y,
				plot_max.y);
			const float segment_value = chart->values[index - 1] > chart->values[index]
				? chart->values[index - 1]
				: chart->values[index];
			const ImU32 segment_fill = chart->color_by_threshold != 0
				? telemetry_frame_time_color(
					segment_value,
					chart->warning_threshold,
					chart->critical_threshold,
					34,
					fill_color)
				: fill_color;
			const ImU32 segment_glow = chart->color_by_threshold != 0
				? telemetry_frame_time_color(
					segment_value,
					chart->warning_threshold,
					chart->critical_threshold,
					42,
					line_color)
				: IM_COL32(
					static_cast<uint8_t>(chart->line_color[0] * 255.0f),
					static_cast<uint8_t>(chart->line_color[1] * 255.0f),
					static_cast<uint8_t>(chart->line_color[2] * 255.0f),
					42);
			const ImU32 segment_line = chart->color_by_threshold != 0
				? telemetry_frame_time_color(
					segment_value,
					chart->warning_threshold,
					chart->critical_threshold,
					245,
					line_color)
				: line_color;
			draw_list->AddQuadFilled(
				ImVec2(x0, y0),
				ImVec2(x1, y1),
				ImVec2(x1, plot_max.y),
				ImVec2(x0, plot_max.y),
				segment_fill);
			if (!g_deck_theme) {
				draw_list->AddLine(ImVec2(x0, y0), ImVec2(x1, y1), segment_glow, 6.0f);
			}
			draw_list->AddLine(ImVec2(x0, y0), ImVec2(x1, y1), segment_line, 2.0f);
		}

		const float last_y = telemetry_y(
			chart->values[chart->count - 1],
			chart->scale_min,
			chart->scale_max,
			plot_min.y,
			plot_max.y);
		const ImU32 last_color = chart->color_by_threshold != 0
			? telemetry_frame_time_color(
				chart->values[chart->count - 1],
				chart->warning_threshold,
				chart->critical_threshold,
				255,
				line_color)
			: line_color;
		const ImU32 last_glow = chart->color_by_threshold != 0
			? telemetry_frame_time_color(
				chart->values[chart->count - 1],
				chart->warning_threshold,
				chart->critical_threshold,
				70,
				line_color)
			: IM_COL32(
				static_cast<uint8_t>(chart->line_color[0] * 255.0f),
				static_cast<uint8_t>(chart->line_color[1] * 255.0f),
				static_cast<uint8_t>(chart->line_color[2] * 255.0f),
				70);
		if (!g_deck_theme) {
			draw_list->AddCircleFilled(ImVec2(plot_max.x, last_y), 7.0f, last_glow);
		}
		draw_list->AddCircleFilled(ImVec2(plot_max.x, last_y), 3.4f, last_color);
	}

	const ImU32 overflow_color = IM_COL32(255, 101, 91, 235);
	for (int32_t index = 0; index < chart->count; ++index) {
		const float x = plot_min.x
			+ (plot_max.x - plot_min.x) * static_cast<float>(index) / denominator;
		if (chart->values[index] > chart->scale_max) {
			draw_list->AddTriangleFilled(
				ImVec2(x, plot_min.y + 1.0f),
				ImVec2(x - 4.0f, plot_min.y + 8.0f),
				ImVec2(x + 4.0f, plot_min.y + 8.0f),
				overflow_color);
		} else if (chart->values[index] < chart->scale_min) {
			draw_list->AddTriangleFilled(
				ImVec2(x, plot_max.y - 1.0f),
				ImVec2(x - 4.0f, plot_max.y - 8.0f),
				ImVec2(x + 4.0f, plot_max.y - 8.0f),
				overflow_color);
		}
	}

	if (ImGui::IsItemHovered()) {
		const float mouse_fraction = clamp_float(
			(ImGui::GetIO().MousePos.x - plot_min.x) / (plot_max.x - plot_min.x),
			0.0f,
			1.0f);
		const int32_t index = static_cast<int32_t>(
			mouse_fraction * static_cast<float>(chart->count - 1) + 0.5f);
		const float x = plot_min.x
			+ (plot_max.x - plot_min.x) * static_cast<float>(index) / denominator;
		const float y = telemetry_y(
			chart->values[index],
			chart->scale_min,
			chart->scale_max,
			plot_min.y,
			plot_max.y);
		draw_list->AddLine(
			ImVec2(x, plot_min.y),
			ImVec2(x, plot_max.y),
			g_deck_theme ? IM_COL32(236, 232, 225, 70) : IM_COL32(185, 229, 207, 95));
		draw_list->AddCircleFilled(ImVec2(x, y), 4.0f, line_color);
		ImGui::BeginTooltip();
		const int32_t frames_ago = chart->count - 1 - index;
		const float seconds_ago = static_cast<float>(frames_ago)
			* chart->sample_interval_seconds;
		if (frame_timeline && frames_ago > 0) {
			ImGui::Text(
				"%d frame%s ago  %.1f%s",
				frames_ago,
				frames_ago == 1 ? "" : "s",
				chart->values[index],
				chart->value_suffix != nullptr ? chart->value_suffix : "");
		} else if (!frame_timeline && seconds_ago >= 0.5f) {
			ImGui::Text(
				"%.0f sec ago  %.1f%s",
				seconds_ago,
				chart->values[index],
				chart->value_suffix != nullptr ? chart->value_suffix : "");
		} else {
			ImGui::Text(
				"Now  %.1f%s",
				chart->values[index],
				chart->value_suffix != nullptr ? chart->value_suffix : "");
		}
		ImGui::EndTooltip();
	}
}

void psycho_imgui_push_item_width(float width) {
	ImGui::PushItemWidth(width);
}

void psycho_imgui_pop_item_width() {
	ImGui::PopItemWidth();
}

void psycho_imgui_same_line() {
	ImGui::SameLine();
}

void psycho_imgui_scroll_to_bottom() {
	ImGui::SetScrollHereY(1.0f);
}

// Whether the current window/child is scrolled to its newest content. A
// streaming viewer uses this to avoid yanking a reader who scrolled back.
bool psycho_imgui_is_scrolled_to_bottom() {
	if (ImGui::GetCurrentContext() == nullptr) {
		return true;
	}
	return ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 1.0f;
}

// Publish text through the platform clipboard callback installed by the
// backend, so overlays can offer copy actions without touching Win32 directly.
void psycho_imgui_set_clipboard_text(const char* text) {
	if (text != nullptr) {
		ImGui::SetClipboardText(text);
	}
}

void psycho_imgui_display_size(float* width, float* height) {
	if (ImGui::GetCurrentContext() == nullptr) {
		if (width != nullptr) {
			*width = 0.0f;
		}
		if (height != nullptr) {
			*height = 0.0f;
		}
		return;
	}
	const ImVec2 size = ImGui::GetIO().DisplaySize;
	if (width != nullptr) {
		*width = size.x;
	}
	if (height != nullptr) {
		*height = size.y;
	}
}

} // extern "C"

#include "deck_widgets.cpp"
