using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Text;

namespace TinyUa.Core.Binary
{
    /// <summary>
    /// Reads OPC UA binary-encoded data from a byte buffer.
    /// All multi-byte values are read in little-endian order per the OPC UA Binary Encoding specification.
    /// </summary>
    public class BinaryDecoder : IDisposable
    {
        private static readonly long MaxFileTime = DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc).ToFileTimeUtc();
        private byte[] _data;
        private int _offset;
        private int _count;
        private int _position;
        private SegmentReader? _segments;

        // The caller keeps every segment alive through Decode. ReadBytes always
        // creates an independent result, including when it covers an entire page.
        internal BinaryDecoder(ArraySegment<byte>[] segments) : this(Array.Empty<byte>())
        {
            foreach (var part in segments) _count = checked(_count + part.Count);
            _segments = new SegmentReader(segments);
        }

        private sealed class SegmentReader(ArraySegment<byte>[] parts)
        {
            private int _index;
            private int _start;

            private ReadOnlySpan<byte> Current(int position)
            {
                while (position - _start >= parts[_index].Count)
                    _start += parts[_index++].Count;
                return parts[_index].AsSpan(position - _start);
            }

            internal ReadOnlySpan<byte> Slice(int position, int count)
            {
                if (count == 0) return default;
                var current = Current(position);
                if (count <= current.Length) return current[..count];
                // A scalar or string straddles a chunk boundary.
                var copy = GC.AllocateUninitializedArray<byte>(count);
                CopyTo(position, copy);
                return copy;
            }

            internal void CopyTo(int position, Span<byte> destination)
            {
                while (!destination.IsEmpty)
                {
                    var current = Current(position);
                    int take = Math.Min(current.Length, destination.Length);
                    current[..take].CopyTo(destination);
                    destination = destination[take..];
                    position += take;
                }
            }
        }

        /// <summary>
        /// Initializes a new <see cref="BinaryDecoder"/> that reads from the given byte array.
        /// </summary>
        /// <param name="data">The byte array containing the encoded data.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="data"/> is null.</exception>
        public BinaryDecoder(byte[] data)
        {
            _data = data ?? throw new ArgumentNullException(nameof(data));
            _offset = 0;
            _count = data.Length;
            _position = 0;
        }

        /// <summary>
        /// Initializes a new <see cref="BinaryDecoder"/> that reads from a sub-range of the given byte array.
        /// </summary>
        /// <param name="data">The byte array containing the encoded data.</param>
        /// <param name="offset">The zero-based offset in <paramref name="data"/> at which reading begins.</param>
        /// <param name="count">The number of bytes available to read.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="data"/> is null.</exception>
        public BinaryDecoder(byte[] data, int offset, int count)
        {
            _data = data ?? throw new ArgumentNullException(nameof(data));
            if (offset < 0 || count < 0 || offset > data.Length - count)
                throw new ArgumentOutOfRangeException(nameof(count));
            _offset = offset;
            _count = count;
            _position = 0;
        }

        /// <summary>
        /// Gets the current read position within the buffer.
        /// </summary>
        public int Position => _position;

        internal int VariantDepth { get; set; }

        /// <summary>
        /// Gets the total number of bytes available in the buffer.
        /// </summary>
        public int Length => _count;

        /// <summary>
        /// Gets the number of bytes remaining to be read.
        /// </summary>
        public int Remaining => _count - _position;

        /// <summary>
        /// Gets whether there are more bytes available to read.
        /// </summary>
        public bool HasMore => Remaining > 0;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private ReadOnlySpan<byte> ReadSpan(int count)
        {
            if (count < 0 || count > Remaining)
                throw new InvalidOperationException($"Not enough data: need {count}, have {Remaining}");
            ReadOnlySpan<byte> span = _segments == null ? _data.AsSpan(_offset + _position, count)
                : _segments.Slice(_position, count);
            _position += count;
            return span;
        }

        /// <summary>
        /// Reads a <see cref="Boolean"/> value (1 byte, non-zero is true).
        /// </summary>
        /// <returns>The decoded boolean.</returns>
        public bool ReadBoolean()
        {
            return ReadByte() != 0;
        }

        /// <summary>
        /// Reads a signed byte.
        /// </summary>
        /// <returns>The decoded <see cref="SByte"/>.</returns>
        public sbyte ReadSByte()
        {
            return (sbyte)ReadByte();
        }

        /// <summary>
        /// Reads a single unsigned byte.
        /// </summary>
        /// <returns>The decoded <see cref="Byte"/>.</returns>
        public byte ReadByte()
        {
            if (_position >= _count)
                throw new InvalidOperationException("Not enough data: need 1 byte");
            return _segments == null ? _data[_offset + _position++] : ReadSpan(1)[0];
        }

        /// <summary>
        /// Reads a 16-bit signed integer (little-endian).
        /// </summary>
        /// <returns>The decoded <see cref="Int16"/>.</returns>
        public short ReadInt16()
        {
            return BinaryPrimitives.ReadInt16LittleEndian(ReadSpan(2));
        }

        /// <summary>
        /// Reads a 16-bit unsigned integer (little-endian).
        /// </summary>
        /// <returns>The decoded <see cref="UInt16"/>.</returns>
        public ushort ReadUInt16()
        {
            return BinaryPrimitives.ReadUInt16LittleEndian(ReadSpan(2));
        }

        /// <summary>
        /// Reads a 32-bit signed integer (little-endian).
        /// </summary>
        /// <returns>The decoded <see cref="Int32"/>.</returns>
        public int ReadInt32()
        {
            return BinaryPrimitives.ReadInt32LittleEndian(ReadSpan(4));
        }

        /// <summary>
        /// Reads a 32-bit unsigned integer (little-endian).
        /// </summary>
        /// <returns>The decoded <see cref="UInt32"/>.</returns>
        public uint ReadUInt32()
        {
            return BinaryPrimitives.ReadUInt32LittleEndian(ReadSpan(4));
        }

        /// <summary>
        /// Reads a 64-bit signed integer (little-endian).
        /// </summary>
        /// <returns>The decoded <see cref="Int64"/>.</returns>
        public long ReadInt64()
        {
            return BinaryPrimitives.ReadInt64LittleEndian(ReadSpan(8));
        }

        /// <summary>
        /// Reads a 64-bit unsigned integer (little-endian).
        /// </summary>
        /// <returns>The decoded <see cref="UInt64"/>.</returns>
        public ulong ReadUInt64()
        {
            return BinaryPrimitives.ReadUInt64LittleEndian(ReadSpan(8));
        }

        /// <summary>
        /// Reads a 32-bit IEEE 754 single-precision floating-point number (little-endian).
        /// </summary>
        /// <returns>The decoded <see cref="Single"/>.</returns>
        public float ReadFloat()
        {
            return BinaryPrimitives.ReadSingleLittleEndian(ReadSpan(4));
        }

        /// <summary>
        /// Reads a 64-bit IEEE 754 double-precision floating-point number (little-endian).
        /// </summary>
        /// <returns>The decoded <see cref="Double"/>.</returns>
        public double ReadDouble()
        {
            return BinaryPrimitives.ReadDoubleLittleEndian(ReadSpan(8));
        }

        /// <summary>
        /// Reads a length-prefixed UTF-8 string. A negative length indicates null.
        /// </summary>
        /// <returns>The decoded string, or null if the length-prefix was negative.</returns>
        public string? ReadString()
        {
            var length = ReadInt32();
            if (length < -1) throw new InvalidOperationException("Invalid negative length.");
            if (length == -1)
                return null;

            if (length == 0)
                return string.Empty;

            // Decode directly from the internal buffer via a zero-copy span — avoids the
            // intermediate byte[] allocation that ReadBytes would create for every string.
            return Encoding.UTF8.GetString(ReadSpan(length));
        }

        /// <summary>
        /// Reads a length-prefixed byte string (opaque binary data). A negative length indicates null.
        /// </summary>
        /// <returns>The decoded byte array, or null if the length-prefix was negative.</returns>
        public byte[]? ReadByteString()
        {
            var length = ReadInt32();
            if (length < -1) throw new InvalidOperationException("Invalid negative length.");
            if (length == -1)
                return null;

            if (length == 0)
                return Array.Empty<byte>();

            return ReadBytes(length);
        }

        /// <summary>
        /// Reads a <see cref="DateTime"/> encoded as a Windows file-time (64-bit little-endian).
        /// </summary>
        /// <returns>The decoded <see cref="DateTime"/>.</returns>
        public DateTime ReadDateTime()
        {
            var ticks = ReadInt64();
            return FromWinFileTime(ticks);
        }

        /// <summary>
        /// Reads a 16-byte <see cref="Guid"/>.
        /// </summary>
        /// <returns>The decoded <see cref="Guid"/>.</returns>
        public Guid ReadGuid()
        {
            var span = ReadSpan(16);
            return new Guid(span);
        }

        /// <summary>
        /// Reads a raw sequence of bytes of the specified length.
        /// </summary>
        /// <param name="count">The number of bytes to read.</param>
        /// <returns>A byte array containing the bytes read.</returns>
        public byte[] ReadBytes(int count)
        {
            if (count == 0) return Array.Empty<byte>();
            if (count < 0 || count > Remaining)
                throw new InvalidOperationException($"Not enough data: need {count}, have {Remaining}");
            var result = GC.AllocateUninitializedArray<byte>(count);
            if (_segments == null) Buffer.BlockCopy(_data, _offset + _position, result, 0, count);
            else _segments.CopyTo(_position, result);
            _position += count;
            return result;
        }

        private static DateTime FromWinFileTime(long ticks)
        {
            if (ticks <= 0)
                return DateTime.MinValue;

            if (ticks >= MaxFileTime)
                return DateTime.MaxValue;

            return DateTime.FromFileTimeUtc(ticks);
        }

        /// <summary>
        /// Reads a length-prefixed array of elements, decoding each element with the supplied factory.
        /// </summary>
        /// <typeparam name="T">The element type.</typeparam>
        /// <param name="readElement">A factory delegate that produces one element per call.</param>
        /// <returns>An array of decoded elements, or an empty array if length is zero or negative.</returns>
        public T[] ReadArray<T>(Func<T> readElement)
        {
            var length = ReadArrayLength();
            if (length <= 0)
                return Array.Empty<T>();

            // Guard against a malformed/hostile length prefix over-allocating: every element
            // consumes at least one byte, so a valid count cannot exceed the bytes remaining.
            if (length > Remaining)
                throw new InvalidOperationException(
                    $"Array length {length} exceeds remaining buffer ({Remaining} bytes)");

            var result = new T[length];
            for (int i = 0; i < length; i++)
            {
                result[i] = readElement();
            }
            return result;
        }

        /// <summary>
        /// Reads a length-prefixed array of elements, decoding each element with the supplied delegate that receives this decoder.
        /// </summary>
        /// <typeparam name="T">The element type.</typeparam>
        /// <param name="readElement">A delegate that reads one element from this decoder and returns it.</param>
        /// <returns>An array of decoded elements, or an empty array if length is zero or negative.</returns>
        public T[] ReadArray<T>(BinaryDecoderDelegate<T> readElement)
        {
            var length = ReadArrayLength();
            if (length <= 0)
                return Array.Empty<T>();

            if (length > Remaining)
                throw new InvalidOperationException(
                    $"Array length {length} exceeds remaining buffer ({Remaining} bytes)");

            var result = new T[length];
            for (int i = 0; i < length; i++)
            {
                result[i] = readElement(this);
            }
            return result;
        }

        /// <summary>
        /// Reads and validates a 32-bit array length prefix. Returns 0 for null/empty (length ≤ 0).
        /// Throws if the length exceeds the remaining buffer (every element is at least 1 byte)
        /// or a sane maximum to prevent hostile over-allocation.
        /// </summary>
        /// <param name="maxLength">Maximum number of elements allowed (default 1 Mi elements).</param>
        /// <returns>The validated length, or 0 if the prefix was ≤ 0.</returns>
        public int ReadArrayLength(int maxLength = 0x100000) => ReadBoundedArrayLength(maxLength);

        internal int ReadBoundedArrayLength(int maxLength = 0x100000, int minimumElementSize = 1, bool preserveNull = false)
        {
            var length = ReadInt32();
            if (length < -1) throw new InvalidOperationException("Invalid negative array length.");
            if (length <= 0) return preserveNull && length == -1 ? -1 : 0;
            if (minimumElementSize < 1) throw new ArgumentOutOfRangeException(nameof(minimumElementSize));
            if (length > Remaining / minimumElementSize)
                throw new InvalidOperationException(
                    $"Array length {length} exceeds remaining buffer ({Remaining} bytes)");
            if (length > maxLength)
                throw new InvalidOperationException(
                    $"Array length {length} exceeds maximum ({maxLength})");
            return length;
        }

        /// <summary>
        /// Advances the read position by the specified number of bytes without reading them.
        /// </summary>
        /// <param name="count">The number of bytes to skip.</param>
        /// <exception cref="InvalidOperationException">Thrown when there are fewer than <paramref name="count"/> bytes remaining.</exception>
        public void Skip(int count)
        {
            if (count < 0 || count > Remaining)
                throw new InvalidOperationException($"Cannot skip {count} bytes, only {Remaining} remaining");
            _position += count;
        }

        /// <summary>
        /// Reads all remaining bytes from the buffer.
        /// </summary>
        /// <returns>A byte array containing all remaining bytes.</returns>
        public byte[] GetRemainingBytes()
        {
            return ReadBytes(Remaining);
        }

        /// <summary>
        /// Returns a span over all remaining bytes of the underlying buffer without copying, and
        /// advances the read position to the end. The span is only valid while the underlying
        /// buffer is alive and unmodified.
        /// </summary>
        public ReadOnlySpan<byte> ReadRemainingSpan()
        {
            return ReadSpan(Remaining);
        }

        /// <summary>
        /// Resets this decoder to read from a new byte array, starting at position 0.
        /// </summary>
        /// <param name="data">The new byte array to read from.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="data"/> is null.</exception>
        public void Reset(byte[] data)
        {
            _data = data ?? throw new ArgumentNullException(nameof(data));
            _segments = null;
            _offset = 0;
            _count = data.Length;
            _position = 0;
        }

        /// <summary>
        /// Releases all resources used by the <see cref="BinaryDecoder"/>.
        /// </summary>
        public void Dispose()
        {

        }
    }

    /// <summary>
    /// Represents a method that reads a value of type <typeparamref name="T"/> from a <see cref="BinaryDecoder"/>.
    /// </summary>
    /// <typeparam name="T">The type of the decoded value.</typeparam>
    /// <param name="decoder">The <see cref="BinaryDecoder"/> to read from.</param>
    /// <returns>The decoded value.</returns>
    public delegate T BinaryDecoderDelegate<T>(BinaryDecoder decoder);
}
