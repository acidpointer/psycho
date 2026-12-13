// Psycho build unit for the vendored mimalloc single-file library.
//
// This unit compiles upstream `static.c` unchanged and adds read-only queries
// that need mimalloc's internal page layout. Keeping them here leaves the
// `mimalloc` submodule pristine.

#include "static.c"

#if !MI_FREE_IS_CHECKED
#error "mi_psycho_block_start_size requires MI_FREE_IS_CHECKED (page capacity_size and block_recip)"
#endif
#if !MI_ENCODE_FREELIST
#error "mi_psycho_block_query requires MI_ENCODE_FREELIST (keyed free-list links)"
#endif

// Return the usable size of the block that starts exactly at `p`, or 0.
//
// Zero means `p` is not inside a mimalloc page, lies outside the page's
// committed blocks, or points inside a block. Liveness is not checked: the
// start of a free block also returns its size. The page-map lookup accepts any
// pointer value, and `capacity_size` is the atomic field mimalloc itself reads
// from non-owning threads when `MI_FREE_IS_CHECKED` is enabled.
mi_decl_export size_t mi_psycho_block_start_size(const void* p) mi_attr_noexcept {
  mi_page_t* const page = _mi_safe_ptr_page(p);
  if (page == NULL) return 0;
  const size_t offset = (size_t)(mi_addr(p) - mi_addr(mi_page_start(page)));
  if (offset >= mi_page_capacity_size(page)) return 0;
  if (!mi_page_is_block_offset(page, offset)) return 0;
  return mi_page_usable_block_size(page);
}

// Return whether `p` lies inside any arena reserved by this process.
//
// Arena address ranges stay reserved for the process lifetime, so this is the
// stable ownership domain for pointers whose page was already released. It
// scans the arena table linearly and belongs only on cold paths, after
// `mi_psycho_block_start_size` has rejected the pointer.
mi_decl_export bool mi_psycho_arenas_contain(const void* p) mi_attr_noexcept {
  return mi_arenas_contain_ex(p, NULL);
}

// Return the usable size of the block that starts exactly at `p`, or 0, and
// report whether the block's first word is a valid free-list link of its page.
//
// Free-list links are keyed per page and per link address, so an allocated
// block's first word decodes as a link only by chance: the decoded target
// must be the page's NULL marker or a block start inside the committed
// capacity. A block that mimalloc already holds as free always reports true
// unless a stale write replaced its link. The read of the first word is safe
// because the block lies inside the committed capacity. The result is a
// snapshot: a concurrent free or allocation of the same block can change it.
mi_decl_export size_t mi_psycho_block_query(const void* p, bool* holds_free_link) mi_attr_noexcept {
  *holds_free_link = false;
  mi_page_t* const page = _mi_safe_ptr_page(p);
  if (page == NULL) return 0;
  uint8_t* const start = mi_page_start(page);
  const size_t capacity_size = mi_page_capacity_size(page);
  const size_t offset = (size_t)(mi_addr(p) - mi_addr(start));
  if (offset >= capacity_size) return 0;
  if (!mi_page_is_block_offset(page, offset)) return 0;

  const mi_block_t* const block = (const mi_block_t*)p;
  bool valid;
  const mi_block_t* const next = mi_block_decode(page, block, mi_block_link(block), &valid);
  if (valid && next != NULL) {
    const size_t next_offset = (size_t)(mi_addr(next) - mi_addr(start));
    valid = (next_offset < capacity_size && mi_page_is_block_offset(page, next_offset));
  }
  *holds_free_link = valid;
  return mi_page_usable_block_size(page);
}
