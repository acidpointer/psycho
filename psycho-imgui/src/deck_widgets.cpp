// Psycho deck: an opt-in visual theme and custom-drawn diagnostic widgets.
//
// bridge.cpp includes this file so both share one translation unit, the
// offline test recorder and the clamp helpers. Nothing here runs unless a
// caller asks for it; a host that never opts in keeps apply_psycho_style().
//
// Design rules: warm graphite surfaces, one accent ramp for data and
// selection (amber unless the host passes its own), status colors (good, caution) only for state and always paired
// with a shape or a word. Text wears text colors, never data colors. No
// glow, gradient or animation. Values use the strong face; labels are small
// tracked capitals.
//
// Every widget is a single ImGui item (an InvisibleButton sized to the drawn
// area), so hover help, layout and keyboard navigation behave like stock
// widgets. Text drawn through the draw list is also sent to ImGui's logger,
// which is a no-op unless a test captures the frame. Widgets allocate nothing
// and keep no state between frames.

namespace deck {

// Tokens. Keep in step with the hosts' palettes (helper dashboard_ui.rs,
// OMV screen/runtime/menu.rs).
static const ImU32 k_surface = IM_COL32(17, 18, 20, 255);
static const ImU32 k_panel = IM_COL32(23, 25, 28, 255);
static const ImU32 k_raised = IM_COL32(31, 34, 38, 255);
static const ImU32 k_line = IM_COL32(43, 46, 51, 255);
static const ImU32 k_text = IM_COL32(236, 232, 225, 255);
static const ImU32 k_secondary = IM_COL32(160, 156, 149, 255);
static const ImU32 k_tertiary = IM_COL32(107, 105, 100, 255);
// The host's ordinal accent ramp: full, mid and low steps, each a monotone
// lightness step on k_panel. Bound to bridge.cpp's g_deck_accent, which
// psycho_imgui_apply_deck_style sets and context destruction resets to amber.
static const ImU32& k_accent = g_deck_accent[0];
static const ImU32& k_accent_mid = g_deck_accent[1];
static const ImU32& k_accent_low = g_deck_accent[2];
static const ImU32 k_good = IM_COL32(63, 181, 111, 255);
static const ImU32 k_caution = IM_COL32(238, 138, 87, 255);

static const float k_card_rounding = 8.0f;
static const float k_pad = 14.0f;
static const float k_label_size = 11.0f;
static const float k_tracking = 0.9f;

static ImVec4 v4(ImU32 color) {
	return ImGui::ColorConvertU32ToFloat4(color);
}

static ImVec4 v4a(ImU32 color, float alpha) {
	ImVec4 value = ImGui::ColorConvertU32ToFloat4(color);
	value.w = alpha;
	return value;
}

static bool has_color(const float* color) {
	return color != nullptr && color[3] > 0.0f;
}

static ImU32 rgba(const float* color) {
	if (color == nullptr) {
		return k_text;
	}
	return ImGui::ColorConvertFloat4ToU32(ImVec4(
		clamp_float(color[0], 0.0f, 1.0f),
		clamp_float(color[1], 0.0f, 1.0f),
		clamp_float(color[2], 0.0f, 1.0f),
		clamp_float(color[3], 0.0f, 1.0f)));
}

// Inline min/max keep the helper's CRT import table unchanged.
static float min_f(float a, float b) {
	return a < b ? a : b;
}

static float max_f(float a, float b) {
	return a > b ? a : b;
}

// Snap to the pixel center so 1 px lines stay crisp.
static float crisp(float value) {
	return static_cast<float>(static_cast<int>(value)) + 0.5f;
}

static const char* safe(const char* text) {
	return text != nullptr ? text : "";
}

static ImFont* strong() {
	return g_deck_strong_font != nullptr ? g_deck_strong_font : ImGui::GetFont();
}

static ImFont* body() {
	return ImGui::GetFont();
}

static ImVec2 measure(ImFont* font, float size, const char* text) {
	return font->CalcTextSizeA(size, FLT_MAX, 0.0f, safe(text));
}

// Distance from a text line's top to its baseline.
static float ascent(ImFont* font, float size) {
	ImFontBaked* baked = font->GetFontBaked(size);
	return baked != nullptr ? baked->Ascent : size * 0.8f;
}

// Draw-list text that the offline test logger still observes.
static void text_at(
	ImDrawList* list,
	ImFont* font,
	float size,
	ImVec2 pos,
	ImU32 color,
	const char* text,
	float clip_x = FLT_MAX) {
	const ImVec4 clip(pos.x, pos.y - size, clip_x, pos.y + size * 2.0f);
	list->AddText(font, size, pos, color, safe(text), nullptr, 0.0f, clip_x < FLT_MAX ? &clip : nullptr);
	ImGui::LogText("%s\n", safe(text));
}

static const char* next_glyph(const char* text) {
	const char* next = text + 1;
	while ((*next & 0xC0) == 0x80) {
		++next;
	}
	return next;
}

// Width of a tracked label.
static float label_width(const char* text, float size = k_label_size) {
	ImFont* font = strong();
	float width = 0.0f;
	for (const char* glyph = safe(text); *glyph != 0;) {
		const char* next = next_glyph(glyph);
		width += font->CalcTextSizeA(size, FLT_MAX, 0.0f, glyph, next).x;
		glyph = next;
		if (*glyph != 0) {
			width += k_tracking;
		}
	}
	return width;
}

// Small tracked label, drawn glyph by glyph and cut at `max_x`.
static void label_at(
	ImDrawList* list,
	ImVec2 pos,
	ImU32 color,
	const char* text,
	float max_x = FLT_MAX,
	float size = k_label_size) {
	ImFont* font = strong();
	float x = pos.x;
	for (const char* glyph = safe(text); *glyph != 0;) {
		const char* next = next_glyph(glyph);
		const float advance = font->CalcTextSizeA(size, FLT_MAX, 0.0f, glyph, next).x;
		if (x + advance > max_x) {
			break;
		}
		list->AddText(font, size, ImVec2(x, pos.y), color, glyph, next);
		x += advance + k_tracking;
		glyph = next;
	}
	ImGui::LogText("%s\n", safe(text));
}

static void card(ImDrawList* list, ImVec2 min, ImVec2 max) {
	list->AddRectFilled(min, max, k_panel, k_card_rounding);
	list->AddRect(min, max, k_line, k_card_rounding, 0, 1.0f);
}

enum Marker {
	MarkerRing = 0,
	MarkerDot = 1,
	MarkerDiamond = 2,
};

// Status marker. The shape repeats the state for readers who cannot tell
// the status colors apart.
static void marker(ImDrawList* list, ImVec2 center, Marker kind, ImU32 color) {
	switch (kind) {
	case MarkerDot:
		list->AddCircleFilled(center, 3.5f, color, 16);
		break;
	case MarkerDiamond:
		list->AddQuadFilled(
			ImVec2(center.x, center.y - 4.5f),
			ImVec2(center.x + 4.5f, center.y),
			ImVec2(center.x, center.y + 4.5f),
			ImVec2(center.x - 4.5f, center.y),
			color);
		break;
	default:
		list->AddCircle(center, 3.5f, color, 16, 1.25f);
		break;
	}
}

// Near-black on light fills, white on dark ones.
static ImU32 ink_on(ImU32 fill) {
	const ImVec4 c = v4(fill);
	const float luminance = 0.2126f * c.x + 0.7152f * c.y + 0.0722f * c.z;
	return luminance > 0.55f ? k_surface : IM_COL32(255, 255, 255, 255);
}

// Legend entry: swatch, name, optional value. Returns the entry width and
// draws only when `draw` is set, so callers can measure before wrapping.
static float legend_entry(
	ImDrawList* list,
	ImVec2 at,
	ImU32 swatch,
	bool outlined,
	const char* label,
	const char* value,
	bool draw) {
	const float size = 13.0f;
	const float line = measure(body(), size, "Ag").y;
	const float label_w = measure(body(), size, label).x;
	const bool has_value = value != nullptr && *value != 0;
	const float value_w = has_value ? measure(body(), size, value).x + 6.0f : 0.0f;
	if (draw) {
		const ImVec2 s_min(at.x, crisp(at.y + line * 0.5f - 4.0f) - 0.5f);
		const ImVec2 s_max(s_min.x + 8.0f, s_min.y + 8.0f);
		if (outlined) {
			list->AddRect(s_min, s_max, swatch, 0.0f, 0, 1.0f);
		} else {
			list->AddRectFilled(s_min, s_max, swatch, 2.0f);
		}
		text_at(list, body(), size, ImVec2(at.x + 14.0f, at.y), k_text, label);
		if (has_value) {
			text_at(list, body(), size, ImVec2(at.x + 14.0f + label_w + 6.0f, at.y), k_secondary, value);
		}
	}
	return 14.0f + label_w + value_w;
}

} // namespace deck

extern "C" {

struct PsychoImguiMeter {
	float fraction;
	float color[4];
	const char* value;
	const char* unit;
	const char* label;
	const char* caption;
	// Threshold ticks as fractions of the scale; values outside (0, 1) are
	// not drawn.
	float marks[2];
	float width;
	float height;
};

struct PsychoImguiSegment {
	float value;
	float color[4];
	const char* label;
	const char* detail;
};

struct PsychoImguiVasMap {
	const uint8_t* free_share;
	const uint8_t* reserved_share;
	const uint8_t* private_share;
	const uint8_t* other_share;
	int32_t cells;
	int32_t columns;
	uint64_t cell_bytes;
	uint64_t largest_base;
	uint64_t largest_bytes;
	float height;
};

// Add the deck's faces to the font atlas and make the body face the default.
// Call outside a frame. The font data must outlive the ImGui context.
bool psycho_imgui_load_deck_fonts(
	const void* body_ttf,
	int32_t body_len,
	const void* strong_ttf,
	int32_t strong_len) {
	if (ImGui::GetCurrentContext() == nullptr || body_ttf == nullptr || strong_ttf == nullptr ||
		body_len <= 0 || strong_len <= 0) {
		return false;
	}
	ImGuiIO& io = ImGui::GetIO();
	ImFontConfig config;
	config.FontDataOwnedByAtlas = false;
	config.OversampleH = 2;
	config.OversampleV = 1;
	ImFont* body = io.Fonts->AddFontFromMemoryTTF(const_cast<void*>(body_ttf), body_len, 15.0f, &config);
	ImFont* strong = io.Fonts->AddFontFromMemoryTTF(const_cast<void*>(strong_ttf), strong_len, 15.0f, &config);
	if (body == nullptr || strong == nullptr) {
		return false;
	}
	io.FontDefault = body;
	g_deck_strong_font = strong;
	return true;
}

// Replace the active style with the deck theme. Call outside a frame.
// `accent` is the full, mid and low steps as three RGBA float quadruples;
// null keeps the amber ramp.
void psycho_imgui_apply_deck_style(const float* accent) {
	using namespace deck;
	if (accent != nullptr) {
		g_deck_accent[0] = rgba(accent);
		g_deck_accent[1] = rgba(accent + 4);
		g_deck_accent[2] = rgba(accent + 8);
	}
	ImGui::StyleColorsDark();
	ImGuiStyle& style = ImGui::GetStyle();
	style.FontSizeBase = 15.0f;
	style.WindowPadding = ImVec2(16.0f, 14.0f);
	style.FramePadding = ImVec2(10.0f, 5.0f);
	style.ItemSpacing = ImVec2(10.0f, 8.0f);
	style.ItemInnerSpacing = ImVec2(8.0f, 5.0f);
	style.CellPadding = ImVec2(8.0f, 4.0f);
	style.ScrollbarSize = 10.0f;
	style.GrabMinSize = 10.0f;
	style.WindowRounding = 10.0f;
	style.ChildRounding = k_card_rounding;
	style.FrameRounding = 6.0f;
	style.PopupRounding = 8.0f;
	style.ScrollbarRounding = 6.0f;
	style.GrabRounding = 4.0f;
	style.TabRounding = 6.0f;
	style.WindowBorderSize = 1.0f;
	style.ChildBorderSize = 1.0f;
	style.FrameBorderSize = 0.0f;
	style.PopupBorderSize = 1.0f;
	style.TabBorderSize = 0.0f;
	style.DisabledAlpha = 0.45f;
	style.SeparatorTextBorderSize = 1.0f;
	style.SeparatorTextAlign = ImVec2(0.0f, 0.5f);
	style.SeparatorTextPadding = ImVec2(0.0f, 6.0f);
	style.WindowMenuButtonPosition = ImGuiDir_None;

	const ImVec4 hover(0.165f, 0.180f, 0.200f, 1.0f);
	const ImVec4 pressed(0.200f, 0.216f, 0.240f, 1.0f);
	ImVec4* c = style.Colors;
	c[ImGuiCol_Text] = v4(k_text);
	c[ImGuiCol_TextDisabled] = v4(k_secondary);
	c[ImGuiCol_WindowBg] = v4a(k_surface, 0.985f);
	c[ImGuiCol_ChildBg] = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);
	c[ImGuiCol_PopupBg] = v4a(k_panel, 0.99f);
	c[ImGuiCol_Border] = v4(k_line);
	c[ImGuiCol_BorderShadow] = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);
	c[ImGuiCol_FrameBg] = v4(k_raised);
	c[ImGuiCol_FrameBgHovered] = hover;
	c[ImGuiCol_FrameBgActive] = pressed;
	c[ImGuiCol_InputTextCursor] = v4(k_accent);
	c[ImGuiCol_TitleBg] = v4(k_surface);
	c[ImGuiCol_TitleBgActive] = v4(k_surface);
	c[ImGuiCol_TitleBgCollapsed] = v4(k_surface);
	c[ImGuiCol_MenuBarBg] = v4(k_panel);
	c[ImGuiCol_ScrollbarBg] = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);
	c[ImGuiCol_ScrollbarGrab] = v4(k_line);
	c[ImGuiCol_ScrollbarGrabHovered] = v4(k_tertiary);
	c[ImGuiCol_ScrollbarGrabActive] = v4(k_secondary);
	c[ImGuiCol_CheckMark] = v4(k_accent);
	c[ImGuiCol_SliderGrab] = v4(k_accent_mid);
	c[ImGuiCol_SliderGrabActive] = v4(k_accent);
	c[ImGuiCol_Button] = v4(k_raised);
	c[ImGuiCol_ButtonHovered] = hover;
	c[ImGuiCol_ButtonActive] = pressed;
	c[ImGuiCol_Header] = v4(k_raised);
	c[ImGuiCol_HeaderHovered] = hover;
	c[ImGuiCol_HeaderActive] = pressed;
	c[ImGuiCol_Separator] = v4(k_line);
	c[ImGuiCol_SeparatorHovered] = v4(k_tertiary);
	c[ImGuiCol_SeparatorActive] = v4(k_accent);
	c[ImGuiCol_ResizeGrip] = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);
	c[ImGuiCol_ResizeGripHovered] = v4(k_tertiary);
	c[ImGuiCol_ResizeGripActive] = v4(k_accent);
	c[ImGuiCol_Tab] = v4(k_panel);
	c[ImGuiCol_TabHovered] = hover;
	c[ImGuiCol_TabSelected] = v4(k_raised);
	c[ImGuiCol_TabSelectedOverline] = v4(k_accent);
	c[ImGuiCol_TabDimmed] = v4(k_panel);
	c[ImGuiCol_TabDimmedSelected] = v4(k_raised);
	c[ImGuiCol_TabDimmedSelectedOverline] = v4(k_accent_mid);
	c[ImGuiCol_PlotLines] = v4(k_accent);
	c[ImGuiCol_PlotLinesHovered] = v4(k_text);
	c[ImGuiCol_PlotHistogram] = v4(k_accent);
	c[ImGuiCol_PlotHistogramHovered] = v4(k_text);
	c[ImGuiCol_TableHeaderBg] = v4(k_panel);
	c[ImGuiCol_TableBorderStrong] = v4(k_line);
	c[ImGuiCol_TableBorderLight] = v4(k_raised);
	c[ImGuiCol_TableRowBg] = ImVec4(0.0f, 0.0f, 0.0f, 0.0f);
	c[ImGuiCol_TableRowBgAlt] = ImVec4(1.0f, 1.0f, 1.0f, 0.02f);
	c[ImGuiCol_TextSelectedBg] = v4a(k_accent, 0.28f);
	c[ImGuiCol_DragDropTarget] = v4(k_accent);
	c[ImGuiCol_NavCursor] = v4(k_accent);
	c[ImGuiCol_ModalWindowDimBg] = ImVec4(0.0f, 0.0f, 0.0f, 0.55f);
	g_deck_theme = true;
}

// A movable, title-less window.
bool psycho_imgui_begin_deck_window(const char* id) {
	return ImGui::Begin(
		deck::safe(id),
		nullptr,
		ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse |
			ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
}

// Full-width header. Returns true when the close button was clicked.
bool psycho_imgui_deck_banner(
	const char* title,
	const char* subtitle,
	const char* status,
	const float* status_color) {
	using namespace deck;
	const float width = ImGui::GetContentRegionAvail().x;
	const float height = 48.0f;
	const ImVec2 min = ImGui::GetCursorScreenPos();
	const ImVec2 max(min.x + width, min.y + height);
	ImDrawList* list = ImGui::GetWindowDrawList();

	text_at(list, strong(), 19.0f, ImVec2(min.x, min.y), k_text, title);
	text_at(list, body(), 13.0f, ImVec2(min.x, min.y + 25.0f), k_tertiary, subtitle);

	const float close = 28.0f;
	const ImVec2 close_min(max.x - close, min.y + 1.0f);
	const ImVec2 close_max(close_min.x + close, close_min.y + close);
	ImGui::SetCursorScreenPos(close_min);
	const bool clicked = ImGui::InvisibleButton("##deck_close", ImVec2(close, close));
	PSYCHO_IMGUI_RECORD("##deck_close");
	const bool hovered = ImGui::IsItemHovered();
	if (hovered) {
		list->AddRectFilled(close_min, close_max, k_raised, 6.0f);
	}
	const ImVec2 cc(close_min.x + close * 0.5f, close_min.y + close * 0.5f);
	const float arm = 4.5f;
	const ImU32 cross = hovered ? k_text : k_secondary;
	list->AddLine(ImVec2(cc.x - arm, cc.y - arm), ImVec2(cc.x + arm, cc.y + arm), cross, 1.5f);
	list->AddLine(ImVec2(cc.x - arm, cc.y + arm), ImVec2(cc.x + arm, cc.y - arm), cross, 1.5f);

	const float status_size = 13.0f;
	const ImVec2 extent = measure(body(), status_size, status);
	const float status_x = close_min.x - 18.0f - extent.x;
	marker(list, ImVec2(status_x - 11.0f, cc.y), MarkerDot, rgba(status_color));
	text_at(list, body(), status_size, ImVec2(status_x, cc.y - extent.y * 0.5f), k_secondary, status);

	const float rule = crisp(max.y - 1.0f);
	list->AddLine(ImVec2(min.x, rule), ImVec2(max.x, rule), k_line, 1.0f);
	ImGui::SetCursorScreenPos(min);
	ImGui::Dummy(ImVec2(width, height + 4.0f));
	return clicked;
}

// Sidebar navigation entry. Returns true when clicked.
bool psycho_imgui_nav_item(const char* label, bool selected) {
	using namespace deck;
	const float width = ImGui::GetContentRegionAvail().x;
	const float height = 34.0f;
	const bool clicked = ImGui::InvisibleButton(safe(label), ImVec2(width, height));
	PSYCHO_IMGUI_RECORD(label);
	const bool hovered = ImGui::IsItemHovered();
	const ImVec2 min = ImGui::GetItemRectMin();
	const ImVec2 max = ImGui::GetItemRectMax();
	ImDrawList* list = ImGui::GetWindowDrawList();
	if (selected) {
		list->AddRectFilled(min, max, k_raised, 6.0f);
		list->AddRectFilled(
			ImVec2(min.x, min.y + 9.0f), ImVec2(min.x + 2.0f, max.y - 9.0f), k_accent, 1.0f);
	} else if (hovered) {
		list->AddRectFilled(min, max, IM_COL32(255, 255, 255, 8), 6.0f);
	}
	const float size = 15.0f;
	const ImVec2 extent = measure(body(), size, label);
	text_at(
		list,
		body(),
		size,
		ImVec2(min.x + 14.0f, min.y + (height - extent.y) * 0.5f),
		selected || hovered ? k_text : k_secondary,
		label);
	return clicked;
}

// Page title in the strong face with a secondary subtitle.
void psycho_imgui_page_title(const char* title, const char* subtitle) {
	using namespace deck;
	const float width = ImGui::GetContentRegionAvail().x;
	const ImVec2 min = ImGui::GetCursorScreenPos();
	ImDrawList* list = ImGui::GetWindowDrawList();
	const float title_size = 22.0f;
	const float title_h = measure(strong(), title_size, "Ag").y;
	text_at(list, strong(), title_size, min, k_text, title);
	const float subtitle_h = subtitle != nullptr && *subtitle != 0 ? measure(body(), 14.0f, "Ag").y : 0.0f;
	if (subtitle_h > 0.0f) {
		text_at(list, body(), 14.0f, ImVec2(min.x, min.y + title_h + 2.0f), k_secondary, subtitle, min.x + width);
	}
	ImGui::Dummy(ImVec2(width, title_h + 2.0f + subtitle_h + 8.0f));
}

// One row of a meter list: name left, figure right, thin bar below.
void psycho_imgui_meter_row(const char* id, const char* label, const char* value, float fraction, const float* color) {
	using namespace deck;
	const float width = ImGui::GetContentRegionAvail().x;
	const float text_size = 14.0f;
	const float line = measure(body(), text_size, "Ag").y;
	const float bar_h = 4.0f;
	const float height = line + 6.0f + bar_h + 4.0f;
	ImGui::InvisibleButton(safe(id), ImVec2(width, height));
	const ImVec2 min = ImGui::GetItemRectMin();
	const ImVec2 max = ImGui::GetItemRectMax();
	ImDrawList* list = ImGui::GetWindowDrawList();
	const ImVec2 value_extent = measure(body(), 13.0f, value);
	const float value_x = max.x - value_extent.x;
	text_at(list, body(), text_size, min, k_text, label, value_x - 12.0f);
	text_at(list, body(), 13.0f, ImVec2(value_x, min.y + (line - value_extent.y) * 0.5f), k_secondary, value);
	const float bar_y = min.y + line + 6.0f;
	list->AddRectFilled(ImVec2(min.x, bar_y), ImVec2(max.x, bar_y + bar_h), k_raised, bar_h * 0.5f);
	const float share = clamp_float(fraction, 0.0f, 1.0f);
	if (share > 0.0f) {
		list->AddRectFilled(
			ImVec2(min.x, bar_y), ImVec2(min.x + max_f(share * width, bar_h), bar_y + bar_h),
			rgba(color), bar_h * 0.5f);
	}
}

// Small tracked section label followed by a hairline rule.
void psycho_imgui_section_title(const char* title) {
	using namespace deck;
	const float width = ImGui::GetContentRegionAvail().x;
	const ImVec2 min = ImGui::GetCursorScreenPos();
	ImDrawList* list = ImGui::GetWindowDrawList();
	const float line = measure(strong(), k_label_size, "A").y;
	ImGui::Dummy(ImVec2(width, line + 6.0f));
	label_at(list, ImVec2(min.x, min.y + 2.0f), k_secondary, title);
	const float y = crisp(min.y + 2.0f + line * 0.5f);
	const float start = min.x + label_width(title) + 10.0f;
	if (start < min.x + width) {
		list->AddLine(ImVec2(start, y), ImVec2(min.x + width, y), k_line, 1.0f);
	}
}

// Headline value card: tracked label, value in the strong face, caption.
// A visible `color` adds a status dot before the value.
void psycho_imgui_stat_tile(
	const char* id,
	const char* label,
	const char* value,
	const char* caption,
	const float* color,
	float width,
	float height) {
	using namespace deck;
	if (width <= 0.0f) {
		width = ImGui::GetContentRegionAvail().x;
	}
	if (height <= 0.0f) {
		height = 92.0f;
	}
	ImGui::InvisibleButton(safe(id), ImVec2(width, height));
	const ImVec2 min = ImGui::GetItemRectMin();
	const ImVec2 max = ImGui::GetItemRectMax();
	ImDrawList* list = ImGui::GetWindowDrawList();
	card(list, min, max);
	const float right = max.x - k_pad;
	label_at(list, ImVec2(min.x + k_pad, min.y + 13.0f), k_secondary, label, right);

	const float value_size = 24.0f;
	const float value_y = min.y + 31.0f;
	float value_x = min.x + k_pad;
	if (has_color(color)) {
		// Center the dot on the cap height, not the line box.
		const float cap_center = value_y + ascent(strong(), value_size) - value_size * 0.36f;
		marker(list, ImVec2(value_x + 3.5f, cap_center), MarkerDot, rgba(color));
		value_x += 15.0f;
	}
	text_at(list, strong(), value_size, ImVec2(value_x, value_y), k_text, value, right);
	text_at(list, body(), 13.0f, ImVec2(min.x + k_pad, max.y - 29.0f), k_secondary, caption, right);
}

// Value card with a horizontal meter: label, value with unit, the bar with
// optional threshold ticks, caption.
void psycho_imgui_meter(const char* id, const PsychoImguiMeter* meter) {
	using namespace deck;
	if (meter == nullptr) {
		return;
	}
	const float width = meter->width > 0.0f ? meter->width : ImGui::GetContentRegionAvail().x;
	const float height = meter->height > 0.0f ? meter->height : 112.0f;
	ImGui::InvisibleButton(safe(id), ImVec2(width, height));
	const ImVec2 min = ImGui::GetItemRectMin();
	const ImVec2 max = ImGui::GetItemRectMax();
	ImDrawList* list = ImGui::GetWindowDrawList();
	card(list, min, max);
	const float left = min.x + k_pad;
	const float right = max.x - k_pad;
	label_at(list, ImVec2(left, min.y + 13.0f), k_secondary, meter->label, right);

	const float value_size = 24.0f;
	const float value_y = min.y + 31.0f;
	text_at(list, strong(), value_size, ImVec2(left, value_y), k_text, meter->value, right);
	const float value_w = measure(strong(), value_size, meter->value).x;
	const float unit_size = 13.0f;
	const float baseline = value_y + ascent(strong(), value_size);
	text_at(
		list,
		body(),
		unit_size,
		ImVec2(left + value_w + 6.0f, baseline - ascent(body(), unit_size)),
		k_secondary,
		meter->unit,
		right);

	const float bar_y = min.y + 68.0f;
	const float bar_h = 6.0f;
	const float bar_w = right - left;
	list->AddRectFilled(ImVec2(left, bar_y), ImVec2(right, bar_y + bar_h), k_raised, bar_h * 0.5f);
	const float fraction = clamp_float(meter->fraction, 0.0f, 1.0f);
	if (fraction > 0.0f) {
		const float fill = max_f(fraction * bar_w, bar_h);
		list->AddRectFilled(
			ImVec2(left, bar_y), ImVec2(left + fill, bar_y + bar_h), rgba(meter->color), bar_h * 0.5f);
	}
	for (float mark : meter->marks) {
		if (mark > 0.0f && mark < 1.0f) {
			const float x = crisp(left + mark * bar_w);
			list->AddLine(ImVec2(x, bar_y - 3.0f), ImVec2(x, bar_y + bar_h + 3.0f), k_tertiary, 1.0f);
		}
	}
	text_at(list, body(), 13.0f, ImVec2(left, max.y - 29.0f), k_secondary, meter->caption, right);
}

// One whole split into parts: blocks with a 2 px surface gap, the share
// printed inside a block when it fits, per-part hover, and a legend.
void psycho_imgui_stacked_bar(
	const char* id,
	const PsychoImguiSegment* segments,
	int32_t count,
	float total,
	float height) {
	using namespace deck;
	if (segments == nullptr || count <= 0) {
		return;
	}
	const float width = ImGui::GetContentRegionAvail().x;
	height = height > 0.0f ? min_f(height, 28.0f) : 20.0f;
	if (total <= 0.0f) {
		for (int32_t i = 0; i < count; ++i) {
			total += max_f(segments[i].value, 0.0f);
		}
	}
	ImGui::InvisibleButton(safe(id), ImVec2(width, height));
	const bool hovered = ImGui::IsItemHovered();
	const ImVec2 min = ImGui::GetItemRectMin();
	const ImVec2 max = ImGui::GetItemRectMax();
	ImDrawList* list = ImGui::GetWindowDrawList();
	const float rounding = min_f(4.0f, height * 0.5f);
	const float gap = 2.0f;

	int32_t visible = 0;
	if (total > 0.0f) {
		for (int32_t i = 0; i < count; ++i) {
			if (max_f(segments[i].value, 0.0f) / total * width >= 1.0f) {
				++visible;
			}
		}
	}
	int32_t hovered_segment = -1;
	if (visible == 0) {
		list->AddRectFilled(min, max, k_raised, rounding);
	} else {
		const float span = width - gap * static_cast<float>(visible - 1);
		float x = min.x;
		for (int32_t i = 0; i < count; ++i) {
			const float share = max_f(segments[i].value, 0.0f) / total;
			if (share * width < 1.0f) {
				continue;
			}
			const float next = min_f(x + share * span, max.x);
			const ImU32 fill = rgba(segments[i].color);
			list->AddRectFilled(ImVec2(x, min.y), ImVec2(next, max.y), fill, rounding);
			if (height >= 16.0f) {
				char percent[8];
				std::snprintf(percent, sizeof(percent), "%d%%", static_cast<int>(share * 100.0f + 0.5f));
				const ImVec2 extent = measure(strong(), 12.0f, percent);
				if (extent.x + 12.0f <= next - x) {
					list->AddText(
						strong(), 12.0f,
						ImVec2(x + 6.0f, min.y + (height - extent.y) * 0.5f),
						ink_on(fill), percent);
				}
			}
			const float mouse = ImGui::GetIO().MousePos.x;
			if (hovered && mouse >= x && mouse < next + gap) {
				hovered_segment = i;
			}
			x = next + gap;
		}
	}
	if (hovered_segment >= 0) {
		const PsychoImguiSegment& part = segments[hovered_segment];
		ImGui::BeginTooltip();
		ImGui::PushFont(strong(), 0.0f);
		ImGui::TextUnformatted(safe(part.label));
		ImGui::PopFont();
		ImGui::TextUnformatted(safe(part.detail));
		ImGui::TextDisabled(
			"%d%% of the whole",
			static_cast<int>(max_f(part.value, 0.0f) / total * 100.0f + 0.5f));
		ImGui::EndTooltip();
	}

	// Legend in block order, wrapping to the row width.
	const ImVec2 origin(min.x, max.y + 8.0f);
	const float line = measure(body(), 13.0f, "Ag").y + 4.0f;
	ImVec2 at = origin;
	for (int32_t i = 0; i < count; ++i) {
		const ImU32 swatch = rgba(segments[i].color);
		const float entry = legend_entry(list, at, swatch, false, segments[i].label, segments[i].detail, false);
		if (at.x > origin.x && at.x + entry > origin.x + width) {
			at = ImVec2(origin.x, at.y + line);
		}
		legend_entry(list, at, swatch, false, segments[i].label, segments[i].detail, true);
		at.x += entry + 18.0f;
	}
	ImGui::SetCursorScreenPos(ImVec2(min.x, max.y));
	ImGui::Dummy(ImVec2(width, at.y + line - max.y + 4.0f));
}

// Address-space occupancy grid with its legend. Each cell fills from the
// bottom with private, mapped/image and reserved shares; free space stays
// empty. Cells of the largest free opening carry an outline.
void psycho_imgui_vas_map(const char* id, const PsychoImguiVasMap* map) {
	using namespace deck;
	if (map == nullptr || map->cells <= 0 || map->columns <= 0 || map->free_share == nullptr ||
		map->reserved_share == nullptr || map->private_share == nullptr ||
		map->other_share == nullptr || map->cell_bytes == 0) {
		return;
	}
	const int32_t rows = (map->cells + map->columns - 1) / map->columns;
	const float label_size = 11.5f;
	const float label_width = measure(body(), label_size, "0.0 GiB").x + 12.0f;
	const float width = ImGui::GetContentRegionAvail().x;
	const float gap = 2.0f;
	const float grid_w = width - label_width;
	// Cell edges sit on whole pixels and the grid spans the full row, so
	// every gap is exactly `gap` wide.
	const float pitch = (grid_w + gap) / static_cast<float>(map->columns);
	const float cell_w = max_f(pitch - gap, 4.0f);
	const float cell_h = map->height > 0.0f
		? max_f((map->height - gap * (rows - 1)) / rows, 4.0f)
		: clamp_float(static_cast<float>(static_cast<int>(cell_w * 0.42f)), 10.0f, 22.0f);
	const float grid_h = rows * cell_h + gap * (rows - 1);
	const float legend_gap = 10.0f;
	const float legend_h = measure(body(), 13.0f, "Ag").y;
	ImGui::InvisibleButton(safe(id), ImVec2(width, grid_h + legend_gap + legend_h));
	const bool hovered = ImGui::IsItemHovered();
	const ImVec2 origin = ImGui::GetItemRectMin();
	ImDrawList* list = ImGui::GetWindowDrawList();
	const float grid_x = origin.x + label_width;
	auto cell_left = [&](int32_t col) {
		return static_cast<float>(static_cast<int>(grid_x + col * pitch));
	};
	auto cell_right = [&](int32_t col) {
		return static_cast<float>(static_cast<int>(grid_x + (col + 1) * pitch)) - gap;
	};
	const ImVec2 mouse = ImGui::GetIO().MousePos;
	const uint64_t hole_begin = map->largest_base;
	const uint64_t hole_end = map->largest_base + map->largest_bytes;
	const ImU32 hole_outline = IM_COL32(236, 232, 225, 150);
	int32_t hovered_cell = -1;

	for (int32_t row = 0; row < rows; ++row) {
		const float row_y = origin.y + row * (cell_h + gap);
		char address[24];
		std::snprintf(address, sizeof(address), "%.1f GiB",
			static_cast<double>(static_cast<uint64_t>(row) * map->columns * map->cell_bytes) /
				(1024.0 * 1024.0 * 1024.0));
		const ImVec2 extent = measure(body(), label_size, address);
		list->AddText(
			body(), label_size,
			ImVec2(origin.x + label_width - 12.0f - extent.x, row_y + (cell_h - extent.y) * 0.5f),
			k_tertiary, address);
		for (int32_t col = 0; col < map->columns; ++col) {
			const int32_t cell = row * map->columns + col;
			if (cell >= map->cells) {
				break;
			}
			const ImVec2 cmin(cell_left(col), row_y);
			const ImVec2 cmax(cell_right(col), cmin.y + cell_h);
			list->AddRectFilled(cmin, cmax, k_raised);
			const float shares[3] = {
				map->private_share[cell] / 255.0f,
				map->other_share[cell] / 255.0f,
				map->reserved_share[cell] / 255.0f,
			};
			const ImU32 colors[3] = {k_accent, k_accent_mid, k_accent_low};
			float y = cmax.y;
			for (int s = 0; s < 3; ++s) {
				const float h = shares[s] * cell_h;
				if (h >= 0.5f) {
					list->AddRectFilled(ImVec2(cmin.x, max_f(y - h, cmin.y)), ImVec2(cmax.x, y), colors[s]);
					y -= h;
				}
			}
			const uint64_t begin = static_cast<uint64_t>(cell) * map->cell_bytes;
			const uint64_t end = begin + map->cell_bytes;
			if (map->largest_bytes > 0 && begin < hole_end && end > hole_begin) {
				list->AddRect(
					ImVec2(cmin.x + 0.5f, cmin.y + 0.5f), ImVec2(cmax.x - 0.5f, cmax.y - 0.5f),
					hole_outline, 0.0f, 0, 1.0f);
			}
			if (hovered && mouse.x >= cmin.x && mouse.x < cmax.x + gap && mouse.y >= cmin.y &&
				mouse.y < cmax.y + gap) {
				hovered_cell = cell;
			}
		}
	}
	if (hovered_cell >= 0) {
		const int32_t row = hovered_cell / map->columns;
		const int32_t col = hovered_cell % map->columns;
		const float top = origin.y + row * (cell_h + gap);
		list->AddRect(
			ImVec2(cell_left(col) - 1.0f, top - 1.0f), ImVec2(cell_right(col) + 1.0f, top + cell_h + 1.0f),
			k_text, 0.0f, 0, 1.5f);
	}

	// Legend under the grid.
	ImVec2 at(grid_x, origin.y + grid_h + legend_gap);
	struct LegendItem {
		ImU32 color;
		bool outlined;
		const char* label;
	};
	const LegendItem legend[5] = {
		{k_accent, false, "Private"},
		{k_accent_mid, false, "Mapped / image"},
		{k_accent_low, false, "Reserved"},
		{k_line, false, "Free"},
		{hole_outline, true, "Largest opening"},
	};
	for (const LegendItem& entry : legend) {
		at.x += legend_entry(list, at, entry.color, entry.outlined, entry.label, nullptr, true) + 18.0f;
	}

	if (hovered_cell >= 0) {
		const uint64_t begin = static_cast<uint64_t>(hovered_cell) * map->cell_bytes;
		const uint64_t last = begin + map->cell_bytes - 1;
		const int shares[4] = {
			map->private_share[hovered_cell] * 100 / 255,
			map->other_share[hovered_cell] * 100 / 255,
			map->reserved_share[hovered_cell] * 100 / 255,
			map->free_share[hovered_cell] * 100 / 255,
		};
		const ImU32 swatches[4] = {k_accent, k_accent_mid, k_accent_low, k_line};
		const char* names[4] = {"Private", "Mapped / image", "Reserved", "Free"};
		ImGui::BeginTooltip();
		ImGui::PushFont(strong(), 0.0f);
		ImGui::Text("0x%08llX - 0x%08llX",
			static_cast<unsigned long long>(begin), static_cast<unsigned long long>(last));
		ImGui::PopFont();
		const float value_x = ImGui::GetCursorPosX() + 140.0f;
		for (int i = 0; i < 4; ++i) {
			ImDrawList* tip = ImGui::GetWindowDrawList();
			const ImVec2 row = ImGui::GetCursorScreenPos();
			const float line = ImGui::GetTextLineHeight();
			const ImVec2 s_min(row.x, crisp(row.y + line * 0.5f - 4.0f) - 0.5f);
			tip->AddRectFilled(s_min, ImVec2(s_min.x + 8.0f, s_min.y + 8.0f), swatches[i], 2.0f);
			ImGui::Dummy(ImVec2(14.0f, line));
			ImGui::SameLine(0.0f, 0.0f);
			ImGui::TextUnformatted(names[i]);
			ImGui::SameLine(value_x);
			ImGui::Text("%d%%", shares[i]);
		}
		if (map->largest_bytes > 0 && begin < hole_end && last + 1 > hole_begin) {
			ImGui::Spacing();
			ImGui::TextDisabled("Part of the largest free opening");
		}
		ImGui::EndTooltip();
	}
}

// Feature row. state: 0 off in config, 1 configured but not running,
// 2 live, 3 live with recorded activity.
void psycho_imgui_feature_tile(const char* id, const char* label, const char* detail, int32_t state, float width) {
	using namespace deck;
	if (width <= 0.0f) {
		width = ImGui::GetContentRegionAvail().x;
	}
	const float height = 36.0f;
	ImGui::InvisibleButton(safe(id), ImVec2(width, height));
	const bool hovered = ImGui::IsItemHovered();
	const ImVec2 min = ImGui::GetItemRectMin();
	const ImVec2 max = ImGui::GetItemRectMax();
	ImDrawList* list = ImGui::GetWindowDrawList();
	list->AddRectFilled(min, max, hovered ? k_raised : k_panel, 6.0f);
	list->AddRect(min, max, k_line, 6.0f, 0, 1.0f);

	Marker shape = MarkerRing;
	ImU32 shape_color = k_tertiary;
	ImU32 label_color = k_text;
	ImU32 detail_color = k_secondary;
	switch (state) {
	case 3:
		shape = MarkerDot;
		shape_color = k_good;
		detail_color = k_text;
		break;
	case 2:
		shape = MarkerDot;
		shape_color = k_good;
		break;
	case 1:
		shape = MarkerDiamond;
		shape_color = k_caution;
		detail_color = k_caution;
		break;
	default:
		label_color = k_tertiary;
		detail_color = k_tertiary;
		break;
	}
	const float center_y = (min.y + max.y) * 0.5f;
	marker(list, ImVec2(min.x + 15.0f, center_y), shape, shape_color);

	const float text_size = 14.0f;
	const float detail_size = 13.0f;
	const ImVec2 detail_extent = measure(body(), detail_size, detail);
	const float detail_x = max.x - 12.0f - detail_extent.x;
	const ImVec2 label_extent = measure(body(), text_size, label);
	text_at(
		list, body(), text_size, ImVec2(min.x + 28.0f, center_y - label_extent.y * 0.5f),
		label_color, label, detail_x - 10.0f);
	text_at(
		list, body(), detail_size, ImVec2(detail_x, center_y - detail_extent.y * 0.5f),
		detail_color, detail);
}

} // extern "C"
