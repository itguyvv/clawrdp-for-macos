//! Stateless BGRA damage detection. The caller commits only after EGFX accepts the frame.
use crate::video::TILE;

#[derive(Default, Debug)]
#[repr(C)]
pub struct CtRawStats {
    pub scanned: usize,
    pub changed: usize,
    pub copied: usize,
    pub missed: usize,
}

pub struct Frame<'a> {
    pub data: &'a [u8],
    pub width: usize,
    pub height: usize,
    pub stride: usize,
}

impl Frame<'_> {
    /// One byte per 64x64 tile, row-major. A missing or malformed mask never skips pixels.
    pub fn changes(
        &self,
        shown: &[u8],
        mask: &[u8],
        audit: bool,
        stats: &mut CtRawStats,
    ) -> Vec<(usize, usize)> {
        let row = self.width * 4;
        let full = shown.len() != row * self.height;
        let cols = self.width.div_ceil(TILE);
        let hinted = !full && mask.len() == cols * self.height.div_ceil(TILE);
        let mut changes = Vec::new();
        for (iy, y) in (0..self.height).step_by(TILE).enumerate() {
            let hints = if hinted {
                &mask[iy * cols..(iy + 1) * cols]
            } else {
                &[]
            };
            let mut ix = 0;
            while ix < cols {
                if hinted && !audit && hints[ix] == 0 {
                    ix += 1;
                    continue;
                }
                // Compare a contiguous span per row, not 64 strided reads per tile.
                // A bit per tile records differences, so dense motion exits early.
                let first = ix;
                ix += 1;
                while ix < cols && ix - first < 64 && (!hinted || audit || hints[ix] != 0) {
                    ix += 1;
                }
                stats.scanned += ix - first;
                let all = u64::MAX >> (64 - (ix - first));
                let mut dirty = if full { all } else { 0 };
                let left = first * TILE * 4;
                let right = (ix * TILE * 4).min(row);
                for r in y..(y + TILE).min(self.height) {
                    if dirty == all {
                        break;
                    }
                    let src = &self.data[r * self.stride + left..r * self.stride + right];
                    let dst = &shown[r * row + left..r * row + right];
                    if src == dst {
                        continue;
                    }
                    if ix - first == 1 {
                        dirty = 1;
                        break;
                    }
                    let mut remaining = all & !dirty;
                    while remaining != 0 {
                        let k = remaining.trailing_zeros() as usize;
                        let start = k * TILE * 4;
                        let end = (start + TILE * 4).min(src.len());
                        if src[start..end] != dst[start..end] {
                            dirty |= 1 << k;
                        }
                        remaining &= remaining - 1;
                    }
                }
                while dirty != 0 {
                    let tile = first + dirty.trailing_zeros() as usize;
                    changes.push((tile * TILE, y));
                    stats.missed += usize::from(hinted && hints[tile] == 0);
                    dirty &= dirty - 1;
                }
            }
        }
        stats.changed = changes.len();
        changes
    }

    pub fn commit(&self, shown: &mut Vec<u8>, changes: &[(usize, usize)]) -> usize {
        let row = self.width * 4;
        let size = row * self.height;
        let mut copied = 0;
        // Sequential copies are cheaper for large repaints. Never advance an unexamined tile.
        if shown.len() != size
            || changes.len() == self.width.div_ceil(TILE) * self.height.div_ceil(TILE)
        {
            shown.resize(size, 0);
            if self.stride == row {
                shown.copy_from_slice(&self.data[..size]);
            } else {
                for y in 0..self.height {
                    shown[y * row..(y + 1) * row]
                        .copy_from_slice(&self.data[y * self.stride..y * self.stride + row]);
                }
            }
            return size;
        }
        for &(x, y) in changes {
            let end = (x + TILE).min(self.width) * 4;
            for r in y..(y + TILE).min(self.height) {
                shown[r * row + x * 4..r * row + end]
                    .copy_from_slice(&self.data[r * self.stride + x * 4..r * self.stride + end]);
                copied += end - x * 4;
            }
        }
        copied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_repair_bad_hints_and_commit_only_after_acceptance() {
        let mut pixels = vec![0; 272 * 67];
        let mut shown = vec![0; 65 * 67 * 4];
        pixels[66 * 272 + 256] = 15;
        let f = Frame {
            data: &pixels,
            width: 65,
            height: 67,
            stride: 272,
        };
        let mut stats = CtRawStats::default();
        let changes = f.changes(&shown, &[1, 0, 0, 0], true, &mut stats);
        assert_eq!(changes, [(64, 64)]);
        assert_eq!(stats.missed, 1);
        assert_eq!(shown[66 * 260 + 256], 0);
        assert_eq!(
            f.changes(&shown, &[0], false, &mut CtRawStats::default()),
            changes
        );
        assert_eq!(f.commit(&mut shown, &changes), 12);
        assert_eq!(shown[66 * 260 + 256], 15);
        assert!(
            f.changes(&shown, &[], false, &mut CtRawStats::default())
                .is_empty()
        );
        assert_eq!(
            f.changes(&[], &[0; 4], false, &mut CtRawStats::default())
                .len(),
            4
        );
    }

    #[test]
    fn wide_runs_match_exact_tiles_including_gaps_and_padding() {
        let width = 65 * TILE + 1;
        let stride = width * 4 + 32;
        let mut pixels = vec![0; stride * 67];
        let mut shown = vec![0; width * 4 * 67];
        for (x, y) in [(0, 0), (63 * TILE, 63), (64 * TILE, 5), (width - 1, 66)] {
            pixels[y * stride + x * 4 + 3] = 1;
        }
        pixels[width * 4] = 99;
        let frame = Frame {
            data: &pixels,
            width,
            height: 67,
            stride,
        };
        let mut mask = vec![1; 132];
        mask[63] = 0;
        let mut stats = CtRawStats::default();
        let partial = frame.changes(&shown, &mask, false, &mut stats);
        assert_eq!(partial, [(0, 0), (4096, 0), (4160, 64)]);
        assert_eq!(stats.scanned, 131);
        frame.commit(&mut shown, &partial);
        let mut audit = CtRawStats::default();
        assert_eq!(frame.changes(&shown, &mask, true, &mut audit), [(4032, 0)]);
        assert_eq!(audit.missed, 1);
    }

    #[test]
    fn incremental_matches_full_after_coalescing_and_resize() {
        for (width, height) in [
            (1usize, 1usize),
            (64, 64),
            (65, 129),
            (1080, 1124),
            (3840, 2160),
        ] {
            let stride = width * 4 + 16;
            let mut pixels = vec![0; stride * height];
            let mut shown = vec![];
            let cols = width.div_ceil(TILE);
            let mut mask = vec![0; cols * height.div_ceil(TILE)];
            for n in 0..36 {
                let x = n * 83 % width;
                let y = n * 971 % height;
                pixels[y * stride + x * 4] ^= 127;
                mask[y / TILE * cols + x / TILE] = 1;
                if n % 3 != 2 {
                    continue;
                }
                let f = Frame {
                    data: &pixels,
                    width,
                    height,
                    stride,
                };
                let changes = f.changes(&shown, &mask, false, &mut CtRawStats::default());
                assert_eq!(
                    changes,
                    f.changes(&shown, &[], false, &mut CtRawStats::default())
                );
                f.commit(&mut shown, &changes);
                for y in 0..height {
                    assert_eq!(
                        &shown[y * width * 4..(y + 1) * width * 4],
                        &pixels[y * stride..y * stride + width * 4]
                    );
                }
                mask.fill(0);
            }
        }
    }

    #[test]
    #[ignore = "manual release-mode comparison of diff and reference update only"]
    fn bench_sparse() {
        for (width, height) in [(1080usize, 1124usize), (3840, 2160)] {
            let stride = width * 4;
            let mut pixels = vec![0; stride * height];
            let mut mask = vec![0; width.div_ceil(TILE) * height.div_ceil(TILE)];
            mask[0] = 1;
            for hinted in [false, true] {
                let mut shown = pixels.clone();
                let start = std::time::Instant::now();
                let mut copied = 0;
                for i in 0..120 {
                    pixels[0] ^= 1;
                    let f = Frame {
                        data: &pixels,
                        width,
                        height,
                        stride,
                    };
                    let changes = f.changes(
                        &shown,
                        if hinted { &mask } else { &[] },
                        i % 30 == 0,
                        &mut CtRawStats::default(),
                    );
                    assert_eq!(changes, [(0, 0)]);
                    if hinted {
                        copied += f.commit(&mut shown, &changes);
                    } else {
                        shown.copy_from_slice(&pixels);
                        copied += pixels.len();
                    }
                    std::hint::black_box(&shown);
                }
                println!(
                    "{}x{} hints={} {:.3}ms/frame {} bytes/frame",
                    width,
                    height,
                    hinted,
                    start.elapsed().as_secs_f64() * 1000. / 120.,
                    copied / 120
                );
            }
        }
    }
}
