//! Size classes shared by the primary pool and the exact-spill tier.

pub(super) struct PoolDesc {
    pub(super) item_size: u32,
    pub(super) max_size: u32,
}

/// Largest allocation the pool tier handles. Matches NVHR.
pub(super) const POOL_MAX_SIZE: usize = 3584;

/// Per-class normal reservation sizes. Sum is 552 MB, but with lazy
/// reservation (see module docs) only classes that actually get used
/// consume VA -- total live VA scales to the workload. A class whose
/// `max_size` is 80 MB but which never receives an alloc reserves 0
/// bytes for the life of the process.
///
/// Historical context: the pre-lazy design reserved the entire 512 MB
/// sum at heap init, which stole VA from the game's own working budget.
/// Observed deferred-init largest-hole under heavy TTW modlists was
/// 13 MB with 640 MB pool / 8 MB with 512 MB pool -- the game's own
/// init + DirectX texture pools need a larger contiguous hole than
/// that for coc LOD textures (89 MB request). Lazy reservation
/// eliminates the eager VA cost so the game enters deferred-init with
/// full VA available, and our pools appear as the game's actual
/// working set crosses their size-class thresholds.
///
/// Layout (34 classes, 552 MB total):
///
///   Hot (TESForm/NiNode churn -- biggest reservations):
///     80 B:   80 MB   (Run B saw 8K fails at 64 MB; NVHR uses 128 MB,
///                      80 MB is the "just over observed peak" compromise)
///     96 B:   64 MB   (Run B saw 256 fails at 64 MB; borderline, not bumped)
///
///   Mid-size cascade hotspots:
///     1024 B:         16 MB
///     1280 B:         32 MB   (2026-05-25 run exhausted 1028-1224 B)
///      640 B:         16 MB
///     2048 B:         16 MB
///     2560 B:         16 MB   (2026-05-25 run exhausted 2286/2416 B)
///     3072, 3584 B:   24 MB each
///      512 B:         16 MB
///
///   Small high-frequency classes (Run B saw heavy fails):
///      8, 16 B:       16 MB each (bumped from 8; keep)
///      20, 56 B:      8 MB       (reverted from 16 to save VAS; Run B fails
///                                   were 2K-4K, cascades to 24/32/64 B
///                                   class acceptable)
///
///   Common subclasses:
///     32, 64, 128, 256, 320 B: 16 MB each
///
///   Baseline (never observed saturating): eight lazy 1 MB slabs.
///
/// Accepted exhaust risks on 552 MB budget:
///   - 80 B heavy load (Run B pattern): 80 MB vs 96 MB ideal -> expect
///     some exhausts under sustained stress + coc, not crashes
///   - 1024 B remains 16 MB. If any class fills, exact-size overflow grows
///     under a shared budget instead of consuming unrelated larger classes.
///
/// VAS accounting (the real constraint):
///   pool (552 MB normal + overflow, with a 256 MB diagnostic threshold) +
///   block tier on-demand + game +
///   DirectX textures = fits under 3 GB LAA with ~80-100 MB headroom for
///   contiguous texture allocs at deferred-init. Eagerly reserving this
///   much would be unsafe; lazy subpools keep startup cost at zero.
///   Going much above this budget
///   pool was proven to collapse that headroom to <15 MB and guarantee
///   coc-transition NULL on 89 MB texture VirtualAlloc.
pub(super) const POOL_DESC: &[PoolDesc] = &[
    PoolDesc {
        item_size: 8,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 12,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 16,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 20,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 24,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 28,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 32,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 40,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 48,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 56,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 64,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 80,
        max_size: 80 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 96,
        max_size: 64 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 112,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 128,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 160,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 192,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 224,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 256,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 320,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 384,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 448,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 512,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 640,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 768,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 896,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 1024,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 1280,
        max_size: 32 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 1536,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 1792,
        max_size: 8 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 2048,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 2560,
        max_size: 16 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 3072,
        max_size: 24 * 1024 * 1024,
    },
    PoolDesc {
        item_size: 3584,
        max_size: 24 * 1024 * 1024,
    },
];

/// Number of exact size classes exposed to the block spill tier.
pub(super) const NUM_POOL_CLASSES: usize = POOL_DESC.len();
