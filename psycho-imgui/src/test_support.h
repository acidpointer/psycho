// Offline tests execute the same widgets with real ImGui input. This header is
// compiled only by the test-support feature; release backends do not include it.
#include <string>
#include <vector>
#include "imgui_internal.h"

struct PsychoTestItem {
	std::string label;
	ImVec2 min;
	ImVec2 max;
};
static std::vector<PsychoTestItem> psycho_test_items;
static std::string psycho_test_rendered_text;
static bool psycho_test_active = false;

static void psycho_test_record(const char* label) {
	if (psycho_test_active && ImGui::IsItemVisible()) {
		psycho_test_items.push_back({label, ImGui::GetItemRectMin(), ImGui::GetItemRectMax()});
	}
}
#define PSYCHO_IMGUI_RECORD(label) psycho_test_record(label)

extern "C" {
void psycho_imgui_test_create() {
	ImGui::CreateContext();
	ImGuiIO& io = ImGui::GetIO();
	io.IniFilename = nullptr;
	io.LogFilename = nullptr;
	io.Fonts->AddFontDefaultBitmap();
	unsigned char* pixels;
	int width, height;
	io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
	psycho_test_active = true;
}
void psycho_imgui_test_destroy() {
	ImGui::DestroyContext();
	reset_deck_state();
	psycho_test_active = false;
	psycho_test_items.clear();
	psycho_test_rendered_text.clear();
}
bool psycho_imgui_load_deck_fonts(const void*, int32_t, const void*, int32_t);
void psycho_imgui_apply_deck_style(const float* accent);
// Load the deck faces and theme, then rebuild the headless atlas, which has
// no renderer to rebuild it on demand.
bool psycho_imgui_test_use_deck_theme(
	const void* body,
	int32_t body_len,
	const void* strong,
	int32_t strong_len,
	const float* accent) {
	if (!psycho_imgui_load_deck_fonts(body, body_len, strong, strong_len)) {
		return false;
	}
	psycho_imgui_apply_deck_style(accent);
	unsigned char* pixels;
	int width, height;
	ImGui::GetIO().Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
	return pixels != nullptr && width > 0 && height > 0;
}
void psycho_imgui_test_begin(float width, float height) {
	psycho_test_items.clear();
	ImGuiIO& io = ImGui::GetIO();
	io.DisplaySize = ImVec2(width, height);
	io.DeltaTime = 1.0f / 60.0f;
	ImGui::NewFrame();
}
void psycho_imgui_test_end() {
	psycho_test_rendered_text.clear();
	if (GImGui->LogEnabled) {
		psycho_test_rendered_text = GImGui->LogBuffer.c_str();
		ImGui::LogFinish();
	}
	ImGui::Render();
}
void psycho_imgui_test_capture_text() { ImGui::LogToBuffer(); }
const char* psycho_imgui_test_rendered_text() { return psycho_test_rendered_text.c_str(); }
void psycho_imgui_test_pointer(float x, float y, bool down) {
	ImGui::GetIO().AddMousePosEvent(x, y);
	ImGui::GetIO().AddMouseButtonEvent(0, down);
}
void psycho_imgui_test_text(const char* text) {
	ImGui::GetIO().AddInputCharactersUTF8(text);
}
bool psycho_imgui_test_item(const char* label, float* x, float* y) {
	for (const auto& item : psycho_test_items) {
		if (item.label == label) {
			*x = (item.min.x + item.max.x) * 0.5f;
			*y = (item.min.y + item.max.y) * 0.5f;
			return true;
		}
	}
	return false;
}
}
