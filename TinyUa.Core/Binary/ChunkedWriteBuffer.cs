namespace TinyUa.Core.Binary;

// One owner (the request encoder) keeps all pages alive until the asynchronous
// write completes. Page boundaries match the negotiated symmetric chunk payload.
internal sealed class ChunkedWriteBuffer : IDisposable
{
    private readonly List<BufferLease> _pages = new();
    private readonly int _pageSize;

    internal ChunkedWriteBuffer(int pageSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(pageSize);
        _pageSize = pageSize;
    }
    internal int Length { get; private set; }
    internal int Count => _pages.Count;
    internal ArraySegment<byte> this[int i] => _pages[i].Segment;

    internal void Append(ReadOnlySpan<byte> source)
    {
        Length = checked(Length + source.Length);
        while (!source.IsEmpty)
        {
            if (_pages.Count == 0 || _pages[^1].Length == _pageSize)
            {
                var lease = BufferLease.Rent(_pageSize, BufferSensitivity.Sensitive);
                try { _pages.Add(lease); }
                catch { lease.Dispose(); throw; }
            }
            var page = _pages[^1];
            int take = Math.Min(_pageSize - page.Length, source.Length);
            source[..take].CopyTo(page.CapacitySpan[page.Length..]);
            page.Length += take;
            source = source[take..];
        }
    }

    public void Dispose()
    {
        foreach (var page in _pages) page.Dispose();
        _pages.Clear();
        Length = 0;
    }
}
