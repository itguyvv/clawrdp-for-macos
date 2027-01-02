//! Microsoft ADPCM, stereo, one self-contained block per 20 ms WAVE2.
//! Each block has two seed frames, then one byte per stereo frame.
use ironrdp_rdpsnd::pdu::{AudioFormat, WaveFormat};

pub const FRAMES: usize = 882;
const BYTES: usize = FRAMES + 12;
const COEFS: [(i16, i16); 7] = [
    (256, 0),
    (512, -256),
    (0, 0),
    (192, 64),
    (240, 0),
    (460, -208),
    (392, -232),
];
const ADAPT: [i32; 16] = [
    230, 230, 230, 230, 307, 409, 512, 614, 768, 614, 512, 409, 307, 230, 230, 230,
];

pub fn format() -> AudioFormat {
    let mut extra = Vec::from((FRAMES as u16).to_le_bytes());
    extra.extend_from_slice(&(COEFS.len() as u16).to_le_bytes());
    for (a, b) in COEFS {
        extra.extend_from_slice(&a.to_le_bytes());
        extra.extend_from_slice(&b.to_le_bytes());
    }
    AudioFormat {
        format: WaveFormat::ADPCM,
        n_channels: 2,
        n_samples_per_sec: 44_100,
        n_avg_bytes_per_sec: BYTES as u32 * 50,
        n_block_align: BYTES as u16,
        bits_per_sample: 4,
        data: Some(extra),
    }
}

fn encode(input: &[u8]) -> [u8; BYTES] {
    let mut block = [0; BYTES];
    block[6..10].copy_from_slice(&input[4..8]);
    block[10..14].copy_from_slice(&input[..4]);
    for channel in 0..2 {
        let sample = |i: usize| {
            let j = i * 4 + channel * 2;
            i32::from(i16::from_le_bytes([input[j], input[j + 1]]))
        };
        // Choose the predictor by squared residual on this channel.
        let (mut best, mut predictor, mut initial) = (i64::MAX, 0, 16);
        for (idx, &(a, b)) in COEFS.iter().enumerate() {
            let (mut cost, mut scale) = (0i64, 0);
            for i in 2..FRAMES {
                let e =
                    sample(i) - (sample(i - 1) * i32::from(a) + sample(i - 2) * i32::from(b)) / 256;
                cost += i64::from(e) * i64::from(e);
                if i < 18 {
                    scale += e.abs();
                }
            }
            if cost < best {
                best = cost;
                predictor = idx;
                initial = (scale / 32).clamp(16, 32767);
            }
        }
        block[channel] = predictor as u8;
        let pos = 2 + 2 * channel;
        block[pos..pos + 2].copy_from_slice(&(initial as i16).to_le_bytes());
        let (a, b) = COEFS[predictor];
        let (mut old, mut recent, mut step) = (sample(0), sample(1), initial);
        for i in 2..FRAMES {
            let estimate = (recent * i32::from(a) + old * i32::from(b)) / 256;
            let diff = sample(i) - estimate;
            let code = ((diff + diff.signum() * (step / 2)) / step).clamp(-8, 7);
            let nibble = (code & 15) as u8;
            block[12 + i] |= nibble << (4 - 4 * channel);
            old = recent;
            recent = (estimate + code * step).clamp(-32768, 32767);
            step = (step * ADAPT[nibble as usize] / 256).max(16);
        }
    }
    block
}

#[derive(Default)]
pub(crate) struct Encoder {
    partial: Vec<u8>,
    start: u32,
}

impl Encoder {
    pub fn push(
        &mut self,
        mut data: &[u8],
        ts: u32,
        mut emit: impl FnMut(&[u8], u32) -> bool,
    ) -> bool {
        if data.len() % 4 != 0 {
            return false;
        }
        let mut offset = 0usize;
        let mut ok = true;
        while !data.is_empty() {
            if self.partial.is_empty() {
                self.start = ts.wrapping_add((offset * 1000 / 176400) as u32);
            }
            let take = data.len().min(FRAMES * 4 - self.partial.len());
            self.partial.extend_from_slice(&data[..take]);
            offset += take;
            data = &data[take..];
            if self.partial.len() == FRAMES * 4 {
                ok &= emit(&encode(&self.partial), self.start);
                self.partial.clear();
            }
        }
        ok
    }
}

#[test]
fn packet_alignment_and_split_callbacks() {
    let data = vec![0; FRAMES * 8];
    let mut enc = Encoder::default();
    let mut stamps = Vec::new();
    for (chunk, ts) in [(&data[..1764], 100), (&data[1764..], 110)] {
        assert!(enc.push(chunk, ts, |wave, time| {
            assert_eq!(wave.len(), 894);
            assert_eq!(&wave[2..6], &[16, 0, 16, 0]);
            assert!(wave[6..].iter().all(|&b| b == 0));
            stamps.push(time);
            true
        }));
    }
    assert_eq!(stamps, [100, 120]);
}
