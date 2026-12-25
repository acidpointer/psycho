//! Offline differential and cost checks for the installed light membership hooks.
//! The mapped engine traverses a NiNode, dispatches its actual type getters,
//! moves the original list nodes and updates each geometry's lighting property.
//! All backing storage stays fixed for the traversal. No game entry point runs.

use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use std::{sync::atomic::Ordering::Acquire, time::Instant};

type Visit = unsafe extern "thiscall" fn(*mut usize, *mut usize);

// Native insertion takes a pre-existing fence object. The marker
// payload is distinct from all admitted children. Property flag 12 with type
// 1 keeps misses on the native non-allocating path at B9F541.
struct Scene {
    light: Box<[usize; 0x244 / 4]>,
    root: [usize; 0xac / 4],
    children: Vec<usize>,
    geometry: Vec<[usize; 0xc4 / 4]>,
    members: Vec<[usize; 3]>,
    properties: Vec<[usize; 0x80 / 4]>,
    sources: Vec<[usize; 3]>,
    shader: Box<[usize; 0x8c / 4]>,
}

impl Scene {
    fn new(image: &NativeImage, count: usize) -> Self {
        let mut scene = Self {
            light: Box::new([0; _]),
            root: [0; _],
            children: vec![0; count],
            geometry: vec![[0; _]; count + 1],
            members: vec![[0; 3]; count + 1],
            properties: vec![[0; _]; count],
            sources: vec![[0; 3]; count],
            shader: Box::new([0; _]),
        };
        scene.shader[0] = image.address(0x10af2f8) as usize;
        scene.root[0] = image.address(0x109b5ac) as usize;
        // B9F6A0 bit 11 takes the unconditional bound branch. All children
        // are visible. This isolates membership from light radius math.
        scene.root[0x30 / 4] = 0x800;
        scene.root[0xa0 / 4] = scene.children.as_mut_ptr() as usize;
        scene.root[0xa4 / 4] = count | (count << 16);
        for (geometry, member) in scene.geometry.iter_mut().zip(&mut scene.members) {
            geometry[0] = image.address(0x109cd44) as usize;
            geometry[0x30 / 4] = 0x800;
            geometry[0xc0 / 4] = scene.shader.as_mut_ptr() as usize;
            member[2] = geometry.as_mut_ptr() as usize;
        }
        for i in 0..count {
            let property = &mut scene.properties[i];
            scene.geometry[i + 1][0xa8 / 4] = property.as_mut_ptr() as usize;
            scene.sources[i][2] = scene.light.as_mut_ptr() as usize;
            property[0x1c / 4] = 1;
            property[0x20 / 4] = 1 << 12;
            property[0x60 / 4] = scene.sources[i].as_mut_ptr() as usize;
            property[0x64 / 4] = property[0x60 / 4];
            property[0x68 / 4] = 1;
        }
        scene.light[0xe8 / 4] = count + 1;
        scene.light[0x138 / 4] = scene.members.as_mut_ptr() as usize;
        scene
    }

    fn reset(&mut self, order: &[usize]) {
        let count = self.children.len();
        let base = self.members.as_mut_ptr();
        self.light[0xe0 / 4] = base as usize;
        self.light[0xe4 / 4] = base.wrapping_add(count) as usize;
        for (i, member) in self.members.iter_mut().enumerate() {
            member[0] = if i == count {
                0
            } else {
                base.wrapping_add(i + 1) as usize
            };
            member[1] = if i == 0 {
                0
            } else {
                base.wrapping_add(i - 1) as usize
            };
        }
        for (i, slot) in self.children.iter_mut().enumerate() {
            *slot = self.members[order[i]][2];
            self.properties[i][0x74 / 4] = 0;
            self.properties[i][0x38 / 4] = 123;
        }
    }

    fn verify(&self, order: &[usize]) {
        let count = self.children.len();
        let marker = self.members.as_ptr() as usize;
        assert_eq!(self.light[0x138 / 4], marker);
        assert_eq!(self.light[0xe4 / 4], marker);
        assert_eq!(self.light[0xe8 / 4], count + 1);
        let mut next = self.light[0xe0 / 4];
        let mut previous = 0;
        for (i, &index) in order.iter().enumerate() {
            let member = &self.members[index];
            assert_eq!(next, member.as_ptr() as usize);
            assert_eq!(member[1], previous);
            assert_eq!(member[2], self.children[i]);
            previous = next;
            next = member[0];
            assert_eq!(self.properties[i][0x74 / 4], 1);
            assert_eq!(
                self.properties[i][0x38 / 4],
                if self.light[0xec / 4] == 0 { 123 } else { 0 }
            );
        }
        assert_eq!(next, marker);
        assert_eq!(self.members[0][0], 0);
        assert_eq!(self.members[0][1], previous);
    }
}

fn traversal(image: &NativeImage) -> Visit {
    // Safety: FB9C50 is the isolated ShadowLightShader RTTI initializer.
    // B9F489 sees the normal steady-state flag, avoiding CRT exit registration
    // for the unused new-member temporary. Neither changes executable code.
    unsafe {
        let init: unsafe extern "C" fn() = std::mem::transmute(image.address(0xfb9c50));
        init();
        image.address(0x11fffe4).cast::<u32>().write(1);
        std::mem::transmute(image.address(0xb9f6a0))
    }
}

// Supply the native node pool with one free link and reuse an existing
// fence object. The engine inserts, retains, retires and releases it.
fn open(image: &NativeImage, scene: &mut Scene, order: &[usize]) {
    scene.reset(order);
    scene.light[0x138 / 4] = 0;
    scene.light[0x13c / 4] = scene.geometry[0].as_mut_ptr() as usize;
    scene.geometry[0][1] = 1;
    scene.light[0xe0 / 4] = scene.members[0][0];
    scene.light[0xe8 / 4] = order.len();
    scene.members[1][1] = 0;
    scene.members[0] = [0; 3];
    let marker = scene.members.as_mut_ptr() as usize;
    // Safety: the private global points into our live storage. The next
    // native AddHead consumes the only free node. No other engine user runs.
    unsafe {
        image.address(0x11c5f58).cast::<usize>().write(marker);
        let insert: unsafe extern "thiscall" fn(*mut usize) =
            std::mem::transmute(image.address(0xb9fba0));
        insert(scene.light.as_mut_ptr());
    }
    assert_eq!(scene.light[0x138 / 4], marker);
    assert_eq!(scene.geometry[0][1], 2);
}

fn closed_visit(image: &NativeImage, visit: Visit, scene: &mut Scene, order: &[usize]) {
    open(image, scene, order);
    // Safety: these permutations leave only the marker for BA02B0.
    unsafe { visit(scene.light.as_mut_ptr(), scene.root.as_mut_ptr()) };
    scene.verify(order);
    unsafe {
        let finish: unsafe extern "thiscall" fn(*mut usize) =
            std::mem::transmute(image.address(0xba02b0));
        finish(scene.light.as_mut_ptr());
        let pool = image.address(0x11c5f58).cast::<usize>();
        assert_eq!(pool.read(), scene.members.as_ptr() as usize);
        pool.write(0);
    }
    assert_eq!(scene.geometry[0][1], 1);
    assert_eq!(scene.light[0x138 / 4], 0);
    assert_eq!(scene.light[0xe8 / 4], order.len());
    assert_eq!(scene.members[order[order.len() - 1]][0], 0);
}

fn interrupted(image: &NativeImage, scene: &mut Scene) {
    open(image, scene, &(1..=128).collect::<Vec<_>>());
    // The second member moves before the fence between visits. The
    // first remaining member, marker, list count and tail do not change.
    // The changed predecessor must force a native miss on the next call.
    unsafe {
        let add: Visit = std::mem::transmute(image.address(0xb9f480));
        let move_before: unsafe extern "thiscall" fn(*mut usize, *mut [usize; 3], *mut [usize; 3]) =
            std::mem::transmute(image.address(0xb702e0));
        add(scene.light.as_mut_ptr(), scene.geometry[128].as_mut_ptr());
        let nodes = scene.members.as_mut_ptr();
        move_before(scene.light.as_mut_ptr().add(0xe0 / 4), nodes.add(2), nodes);
        add(scene.light.as_mut_ptr(), scene.geometry[2].as_mut_ptr());
    }
    assert_eq!(scene.properties[1][0x74 / 4], 0);
    assert_eq!(scene.members[2][0], scene.members[0].as_ptr() as usize);
}

// Drive native removal by identity, node reuse, clearing and the alternate
// detach exit. Keep an independent reference so releasing a fixture object
// never invokes an engine destructor on Rust storage.
fn retirement(image: &NativeImage, indexed: bool) {
    let mut scene = Scene::new(image, 128);
    let order: Vec<_> = (1..=128).collect();
    for g in &mut scene.geometry {
        g[1] = 2;
    }
    open(image, &mut scene, &order);
    let light = scene.light.as_mut_ptr();
    // Safety: the private image has a seeded pool and the native list owns
    // one link per geometry. These are the thiscall Add/Remove/Clear entries.
    unsafe {
        let add: Visit = std::mem::transmute(image.address(0xb9f480));
        let remove: unsafe extern "thiscall" fn(*mut usize, *mut usize, usize) =
            std::mem::transmute(image.address(0xba01a0));
        let clear: unsafe extern "thiscall" fn(*mut usize) =
            std::mem::transmute(image.address(0xb9ef30));
        let detach: unsafe extern "thiscall" fn(*mut usize) =
            std::mem::transmute(image.address(0xb9e770));
        add(light, scene.geometry[128].as_mut_ptr());
        if indexed {
            assert_eq!(super::ARMED.load(Acquire), scene.members.as_ptr() as usize);
        }
        let property = scene.geometry[2][0xa8 / 4];
        scene.geometry[2][0xa8 / 4] = 0;
        remove(light, scene.geometry[2].as_mut_ptr(), 0);
        assert_eq!(super::ARMED.load(Acquire), 0);
        assert_eq!(scene.light[0xe8 / 4], 128);
        let pool = image.address(0x11c5f58).cast::<usize>();
        assert_eq!(pool.read(), scene.members[2].as_ptr() as usize);
        scene.geometry[2][0xa8 / 4] = property;
        scene.properties[1][0x20 / 4] = 0;
        add(light, scene.geometry[2].as_mut_ptr());
        assert_eq!(pool.read(), 0);
        assert_eq!(scene.light[0xe0 / 4], scene.members[2].as_ptr() as usize);
        assert_eq!(scene.light[0xe8 / 4], 129);
        detach(light);
        assert_eq!(scene.light[0x138 / 4], 0);
        add(light, scene.geometry[3].as_mut_ptr());
        assert_eq!(scene.properties[2][0x74 / 4], 1);
        assert_eq!(scene.light[0xe8 / 4], 129);
        for g in &mut scene.geometry {
            g[0xa8 / 4] = 0;
        }
        clear(light);
        assert_eq!(&scene.light[0xe0 / 4..=0xe8 / 4], &[0; 3]);
        pool.write(0);
    }
}

fn duplicate_visits(image: &NativeImage, visit: Visit, scene: &mut Scene) {
    let mut order: Vec<_> = (1..=128).collect();
    order[..5].copy_from_slice(&[128, 2, 2, 2, 5]);
    order[125..].copy_from_slice(&[1, 1, 128]);
    scene.members[3][2] = scene.members[2][2];
    open(image, scene, &order);
    // Misses retain property bit 12. Native code must consume the first
    // equal node and then the next, without admitting the third request.
    unsafe { visit(scene.light.as_mut_ptr(), scene.root.as_mut_ptr()) };
    assert_eq!(scene.members[2][0], scene.members[3].as_ptr() as usize);
    assert_eq!(scene.members[0][0], scene.members[4].as_ptr() as usize);
}

#[test]
#[ignore = "requires the supported FalloutNV.exe"]
fn fenced_light_membership_benchmark() {
    let image = NativeImage::load();
    let visit = traversal(&image);
    let mut scene = Scene::new(&image, 128);
    let reverse: Vec<_> = (1..=128).rev().collect();
    closed_visit(&image, visit, &mut scene, &reverse);
    interrupted(&image, &mut scene);
    let native = (
        scene.members.clone(),
        scene.properties.clone(),
        *scene.light,
    );
    retirement(&image, false);
    reused_head(&image, true);
    reused_head(&image, false);
    let mut equal = Scene::new(&image, 128);
    duplicate_visits(&image, visit, &mut equal);
    let duplicate_state = (
        equal.members.clone(),
        equal.properties.clone(),
        *equal.light,
    );
    let patches = super::prepare(|va| image.address(va) as usize).unwrap();
    let applied = patches.map(|p| p.apply().unwrap().unwrap());
    closed_visit(&image, visit, &mut scene, &reverse);
    super::verify_contract(|va| image.address(va) as usize).unwrap();
    super::activate().unwrap();
    closed_visit(&image, visit, &mut scene, &reverse);
    assert_eq!(super::ARMED.load(Acquire), 0);
    interrupted(&image, &mut scene);
    assert_eq!(
        (
            scene.members.clone(),
            scene.properties.clone(),
            *scene.light
        ),
        native
    );
    assert_eq!(super::ARMED.load(Acquire), 0);
    // A fence opened on the owner does not authorize a worker. It has
    // exclusive access to the scene until it joins. B9F6A0 uses no CRT here.
    open(&image, &mut scene, &reverse);
    let light = scene.light.as_mut_ptr() as usize;
    let root = scene.root.as_mut_ptr() as usize;
    std::thread::scope(|scope| {
        scope.spawn(move || unsafe { visit(light as *mut usize, root as *mut usize) });
    });
    scene.verify(&reverse);
    assert_eq!(super::ARMED.load(Acquire), 0);
    retirement(&image, true);
    reused_head(&image, true);
    reused_head(&image, false);
    duplicate_visits(&image, visit, &mut equal);
    assert_eq!(
        (equal.members, equal.properties, *equal.light),
        duplicate_state
    );
    for patch in applied {
        patch.restore().unwrap();
    }

    for count in [64, 256, 1024, 2048] {
        for pattern in [
            Pattern::NoFence,
            Pattern::NoFenceGrowth,
            Pattern::FencedGrowth,
            Pattern::Suppressed,
            Pattern::NewFirst,
            Pattern::OrderedPrefix,
        ] {
            mixed_root(&image, visit, &patches, count, pattern);
        }
    }
    for count in [8, 32, 128, 512, 1024, 1025, 2048] {
        let mut scene = Scene::new(&image, count);
        for pattern in [
            "ordered",
            "reverse",
            "half-shift",
            "one-swap",
            "interleaved",
            "alternating",
        ] {
            let mut order: Vec<_> = (1..=count).collect();
            match pattern {
                "ordered" => (),
                "reverse" => order.reverse(),
                "half-shift" => order.rotate_left(count / 2),
                "one-swap" => order.swap(count / 2, count / 2 + 1),
                // The second distant hit skips an unseen entry. Another
                // common boundary is an inline hit between two long ones.
                "interleaved" => {
                    order.rotate_left(count / 2);
                    order.swap(1, 2);
                }
                "alternating" => {
                    for (i, member) in order.iter_mut().enumerate() {
                        *member = if i % 2 == 0 { count - i / 2 } else { 1 + i / 2 };
                    }
                }
                _ => unreachable!(),
            }
            let mut samples = [[0u128; 51]; 2];
            for round in 0..51 {
                for indexed in [round % 2 == 1, round % 2 == 0] {
                    let installed = indexed.then(|| patches.map(|p| p.apply().unwrap().unwrap()));
                    open(&image, &mut scene, &order);
                    scene.light[0xec / 4] = round % 2;
                    let start = Instant::now();
                    unsafe { visit(scene.light.as_mut_ptr(), scene.root.as_mut_ptr()) };
                    samples[indexed as usize][round] = start.elapsed().as_nanos();
                    scene.verify(&order);
                    if let Some(installed) = installed {
                        if matches!(pattern, "reverse" | "interleaved" | "alternating")
                            && count >= 128
                        {
                            assert_eq!(super::ARMED.load(Acquire), scene.members.as_ptr() as usize);
                        }
                        for patch in installed {
                            patch.restore().unwrap();
                        }
                    }
                }
            }
            for (indexed, row) in samples.iter_mut().enumerate() {
                row.sort_unstable();
                eprintln!(
                    "members={count} {pattern} indexed={indexed} ns p25/50/75={}/{}/{}",
                    row[12], row[25], row[38]
                );
            }
        }
    }
}

// Mixed roots use the native free list for new members. These cases measure
// the complete visit, including the first cold search and all insertions.
#[derive(Clone, Copy, Debug)]
enum Pattern {
    NoFence,
    NoFenceGrowth,
    FencedGrowth,
    Suppressed,
    NewFirst,
    OrderedPrefix,
}

fn mixed_root(
    image: &NativeImage,
    visit: Visit,
    patches: &[super::OwnedCodePatch; super::SITES],
    count: usize,
    pattern: Pattern,
) {
    let mut scene = Scene::new(image, count);
    let fenced = !matches!(pattern, Pattern::NoFence | Pattern::NoFenceGrowth);
    let old = if matches!(pattern, Pattern::NoFence) {
        count
    } else {
        count / 2
    };
    let mut order: Vec<_> = (1..=count).rev().collect();
    if matches!(pattern, Pattern::OrderedPrefix) {
        order.rotate_right(8);
        order[..8].reverse();
    } else if old < count && !matches!(pattern, Pattern::NewFirst) {
        for (i, key) in order.iter_mut().enumerate() {
            *key = if i % 2 == 0 {
                old - i / 2
            } else {
                old + 1 + i / 2
            };
        }
    }
    let pool = image.address(0x11c5f58).cast::<usize>();
    let mut times = [[0u128; 21]; 2];
    let mut stock = None;
    for round in 0..21 {
        for patched in [round % 2 == 1, round % 2 == 0] {
            let installed = patched.then(|| patches.map(|p| p.apply().unwrap().unwrap()));
            super::observe_event(super::EngineEvent::WorldFrame);
            for (member, geometry) in scene.members.iter_mut().zip(&mut scene.geometry) {
                geometry[1] = 2;
                member[2] = geometry.as_mut_ptr() as usize;
            }
            if fenced {
                open(image, &mut scene, &order);
            } else {
                scene.reset(&order);
                scene.light[0x138 / 4] = 0;
                scene.light[0xe0 / 4] = scene.members[1].as_ptr() as usize;
                scene.members[1][1] = 0;
            }
            scene.light[0xe8 / 4] = old + usize::from(fenced);
            scene.light[0xe4 / 4] = scene.members[old].as_ptr() as usize;
            scene.members[old][0] = 0;
            let mut free = 0;
            for i in (old + 1..=count).rev() {
                scene.members[i] = [free, 0, 0];
                free = scene.members[i].as_ptr() as usize;
                if !matches!(pattern, Pattern::Suppressed) {
                    scene.properties[i - 1][0x20 / 4] = 0;
                }
            }
            // Only this fixture uses the PE's node pool. Each successful
            // native AddHead consumes one of the preallocated links.
            unsafe { pool.write(free) };
            let start = Instant::now();
            unsafe { visit(scene.light.as_mut_ptr(), scene.root.as_mut_ptr()) };
            times[patched as usize][round] = start.elapsed().as_nanos();
            let state = (
                *scene.light,
                scene.members.clone(),
                scene.properties.clone(),
                scene.geometry.iter().map(|g| g[1]).collect::<Vec<_>>(),
                unsafe { pool.read() },
            );
            if let Some(ref expected) = stock {
                assert!(
                    state == *expected,
                    "{pattern:?} count={count} round={round} patched={patched}"
                );
            } else {
                assert!(!patched);
                assert_eq!(state.4 == 0, !matches!(pattern, Pattern::Suppressed));
                assert_eq!(state.2[0][0x74 / 4], 1);
                stock = Some(state);
            }
            unsafe { pool.write(0) };
            if let Some(installed) = installed {
                for change in installed {
                    change.restore().unwrap();
                }
            }
        }
    }
    for row in &mut times {
        row.sort_unstable();
    }
    eprintln!(
        "mixed {pattern:?} count={count} native={} installed={} ns",
        times[0][10], times[1][10]
    );
}

// Remove the head and immediately reuse its pool address for different
// geometry. Head, tail and count match the cached header after AddHead.
fn reused_head(image: &NativeImage, by_position: bool) {
    let mut scene = Scene::new(image, 129);
    scene.reset(&(1..=129).collect::<Vec<_>>());
    for g in &mut scene.geometry {
        g[1] = 2;
    }
    let head = scene.members[1].as_ptr() as usize;
    let tail = scene.members[128].as_ptr() as usize;
    scene.light[0x138 / 4] = 0;
    scene.light[0xe0 / 4] = head;
    scene.light[0xe4 / 4] = tail;
    scene.light[0xe8 / 4] = 128;
    scene.members[1][1] = 0;
    scene.members[128][0] = 0;
    scene.properties[128][0x20 / 4] = 0;
    super::observe_event(super::EngineEvent::WorldFrame);
    // The mapped pool is empty. A retained reference prevents destruction.
    // The native remove and insert functions run with no changes to links
    // or count by the fixture between the warm lookups and the final miss.
    unsafe {
        let pool = image.address(0x11c5f58).cast::<usize>();
        pool.write(0);
        let light = scene.light.as_mut_ptr();
        let add: Visit = std::mem::transmute(image.address(0xb9f480));
        let remove: unsafe extern "thiscall" fn(*mut usize, *mut usize, usize) =
            std::mem::transmute(image.address(0xba01a0));
        for i in [128, 127, 126] {
            add(light, scene.geometry[i].as_mut_ptr());
        }
        let property = scene.geometry[1][0xa8 / 4];
        scene.geometry[1][0xa8 / 4] = 0;
        remove(
            light,
            scene.geometry[1].as_mut_ptr(),
            if by_position { head } else { 0 },
        );
        scene.geometry[1][0xa8 / 4] = property;
        assert_eq!(pool.read(), head);
        add(light, scene.geometry[129].as_mut_ptr());
        assert_eq!(pool.read(), 0);
        assert_eq!(&scene.light[0xe0 / 4..=0xe8 / 4], &[head, tail, 128]);
        assert_eq!(scene.members[1][2], scene.geometry[129].as_ptr() as usize);
        add(light, scene.geometry[1].as_mut_ptr());
        assert_eq!(scene.properties[0][0x74 / 4], 0);
        assert_eq!(scene.properties[128][0x74 / 4], 1);
    }
}
