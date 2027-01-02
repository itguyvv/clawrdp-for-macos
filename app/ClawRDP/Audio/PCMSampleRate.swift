import AVFoundation
import Foundation

/// Owned by the serial SCK audio queue. Keep the filter history and
/// fractional phase across callbacks, including digital silence.
final class PCMSampleRate {
    private var converter: AVAudioConverter?
    private final class Input: @unchecked Sendable {
        // Only AVAudioConverter's synchronous input callback touches this.
        var next: AVAudioPCMBuffer?
        init(_ buffer: AVAudioPCMBuffer) { next = buffer }
    }

    func convert(_ pcm: Data, from rate: Double, to target: Int) -> Data? {
        guard !pcm.isEmpty, pcm.count.isMultiple(of: 4), rate.isFinite,
              (8000...192000).contains(rate), [32000, 44100, 48000].contains(target) else { return nil }
        if rate == Double(target) { converter = nil; return pcm }
        if converter?.inputFormat.sampleRate != rate || converter?.outputFormat.sampleRate != Double(target) {
            guard let source = AVAudioFormat(commonFormat: .pcmFormatInt16, sampleRate: rate, channels: 2, interleaved: true),
                  let dest = AVAudioFormat(commonFormat: .pcmFormatInt16, sampleRate: Double(target), channels: 2, interleaved: true),
                  let new = AVAudioConverter(from: source, to: dest) else { return nil }
            new.primeMethod = .none
            new.dither = false
            converter = new
        }
        let frames = AVAudioFrameCount(pcm.count / 4)
        let capacity = AVAudioFrameCount(ceil(Double(frames) * Double(target) / rate)) + 128
        guard let converter,
              let source = AVAudioPCMBuffer(pcmFormat: converter.inputFormat, frameCapacity: frames),
              let output = AVAudioPCMBuffer(pcmFormat: converter.outputFormat, frameCapacity: capacity),
              let dest = source.int16ChannelData?[0] else { return nil }
        source.frameLength = frames
        pcm.copyBytes(to: UnsafeMutableRawBufferPointer(start: dest, count: pcm.count))
        let input = Input(source)
        let status = converter.convert(to: output, error: nil) { _, state in
            guard let next = input.next else { state.pointee = .noDataNow; return nil }
            input.next = nil
            state.pointee = .haveData
            return next
        }
        guard status != .error, output.frameLength > 0, let samples = output.int16ChannelData?[0] else { return nil }
        return Data(bytes: samples, count: Int(output.frameLength) * 4)
    }
}
