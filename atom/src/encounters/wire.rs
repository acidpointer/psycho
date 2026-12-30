//! Bounded primitive encoding for the versioned encounter record.

use super::{MAX_MEMBERS, MAX_SCENE_MEMBERS};
use crate::camera::third_person::Vec3;

pub(super) const PATROLS_VERSION: u32 = 10;

/// Scene history had three fixed family slots through record version 9.
pub(super) fn cast_slots(version: u32) -> usize {
    if version >= PATROLS_VERSION {
        MAX_SCENE_MEMBERS
    } else {
        MAX_MEMBERS
    }
}

pub(super) struct Writer(pub(super) Vec<u8>);

impl Writer {
    pub(super) fn u8(&mut self, value: u8) {
        self.0.push(value);
    }
    pub(super) fn u32(&mut self, value: u32) {
        self.0.extend(value.to_le_bytes());
    }
    pub(super) fn u64(&mut self, value: u64) {
        self.0.extend(value.to_le_bytes());
    }
    pub(super) fn point(&mut self, point: Vec3) {
        for coord in [point.x, point.y, point.z] {
            self.u32(coord.to_bits());
        }
    }
}

pub(super) struct Reader<'a> {
    pub(super) data: &'a [u8],
    pub(super) resolve: &'a dyn Fn(u32) -> Option<u32>,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (bytes, rest) = self.data.split_at_checked(N)?;
        self.data = rest;
        bytes.try_into().ok()
    }
    pub(super) fn u8(&mut self) -> Option<u8> {
        Some(self.take::<1>()?[0])
    }
    pub(super) fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    pub(super) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take()?))
    }
    pub(super) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take()?))
    }
    pub(super) fn remap(&self, id: u32) -> Option<u32> {
        if id != 0 && id >> 24 != 0xff {
            return (self.resolve)(id);
        }
        None
    }
    /// Read an authored ID. The inner value can be absent when its plugin is unloaded.
    pub(super) fn form(&mut self) -> Option<Option<u32>> {
        let id = self.u32()?;
        (id != 0 && id >> 24 != 0xff).then(|| self.remap(id))
    }
    pub(super) fn family(&self, key: u64) -> Option<u64> {
        if key >> 63 != 0 {
            Some(key)
        } else {
            self.remap(u32::try_from(key).ok()?).map(u64::from)
        }
    }
    pub(super) fn point(&mut self) -> Option<Vec3> {
        let point = Vec3::new(
            f32::from_bits(self.u32()?),
            f32::from_bits(self.u32()?),
            f32::from_bits(self.u32()?),
        );
        point.is_finite().then_some(point)
    }
}
