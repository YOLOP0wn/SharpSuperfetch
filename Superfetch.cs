using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using static SharpSuperfetch.Data;

namespace SharpSuperfetch
{
    internal class Superfetch
    {
        [DllImport("ntdll.dll")]
        public static extern NTSTATUS NtQuerySystemInformation(uint InfoClass, IntPtr Info, int Size, out int Length);


        private static void PfiBuildSuperfetchInfo(
            ref SUPERFETCH_INFORMATION superfetchInfo,
            IntPtr buffer,
            uint length,
            SUPERFETCH_INFORMATION_CLASS infoClass)
        {
            superfetchInfo.Version = 45;
            superfetchInfo.Magic = 0x6B756843; // 'kuhC'
            superfetchInfo.Data = buffer;
            superfetchInfo.Length = length;
            superfetchInfo.InfoClass = infoClass;
        }

        public struct MemoryRange
        {
            public ulong Pfn;
            public ulong PageCount;
        }

        private List<MemoryRange> _ranges = new List<MemoryRange>();
        private Dictionary<ulong, ulong> _translations = new Dictionary<ulong, ulong>();

        private const int HeaderSize = 192; // Version(4) + Flags(4) + PfnCount(8) + MemInfo(176)
        private const int EntrySize = 24;   // sizeof(MMPFN_IDENTITY)
        public IReadOnlyList<MemoryRange> Ranges => _ranges;

        public static Superfetch Snapshot()
        {
            var map = new Superfetch();
            map._ranges = QueryRanges();

            foreach (var range in map._ranges)
            {
                int pfnDbSize = HeaderSize + (int)(range.PageCount * (ulong)EntrySize);
                IntPtr pfnDbPtr = Marshal.AllocHGlobal(pfnDbSize);

                try
                {
                    for (int i = 0; i < pfnDbSize; i++) Marshal.WriteByte(pfnDbPtr, i, 0);
                    Marshal.WriteInt32(pfnDbPtr, 0, 1); // Version = 1
                    Marshal.WriteInt32(pfnDbPtr, 4, 1); // RequestFlags = 1
                    Marshal.WriteInt64(pfnDbPtr, 8, (long)range.PageCount); // PfnCount
                    for (ulong i = 0; i < range.PageCount; i++)
                    {
                        IntPtr entryPtr = IntPtr.Add(pfnDbPtr, HeaderSize + (int)i * EntrySize);
                        Marshal.WriteInt64(entryPtr, 8, (long)(range.Pfn + i)); // PageFrameIndex
                    }
                    var sfInfo = new SUPERFETCH_INFORMATION
                    {
                        Version = 45,
                        Magic = 0x6B756843,
                        InfoClass = SUPERFETCH_INFORMATION_CLASS.SuperfetchPfnQuery,
                        Data = pfnDbPtr,
                        Length = (uint)pfnDbSize
                    };
                    IntPtr sfPtr = Marshal.AllocHGlobal(Marshal.SizeOf<SUPERFETCH_INFORMATION>());
                    Marshal.StructureToPtr(sfInfo, sfPtr, false);
                    int resultLength;
                    var status = NtQuerySystemInformation((uint)79, sfPtr, Marshal.SizeOf(sfInfo), out resultLength);
                    Marshal.FreeHGlobal(sfPtr);
                    if (status == Data.NTSTATUS.Success)
                    {
                        for (ulong i = 0; i < range.PageCount; i++)
                        {
                            IntPtr entryPtr = IntPtr.Add(pfnDbPtr, HeaderSize + (int)i * EntrySize);
                            ulong vAddr = (ulong)Marshal.ReadInt64(entryPtr, 16); // u2.VirtualAddress
                            if (vAddr != 0) 
                            {
                                ulong pfn = (ulong)Marshal.ReadInt64(entryPtr, 8);
                                map._translations[vAddr] = pfn << 12;
                            }
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pfnDbPtr);
                }
            }
            return map;
        }


        public ulong Translate(ulong address)
        {
            ulong aligned = address & ~0xFFFUL; 

            if (_translations.TryGetValue(aligned, out ulong physBase))
            {
                ulong offset = address & 0xFFFUL; 
                return physBase + offset;
            }

            throw new InvalidOperationException($"VA {address:X} introuvable dans le Snapshot en cache.");
        }


        private static List<MemoryRange> QueryRanges()
        {
            var originalRanges = PfiQueryMemoryRanges();
            var list = new List<MemoryRange>();
            foreach (var r in originalRanges)
            {
                list.Add(new MemoryRange { Pfn = r.BasePfn, PageCount = r.PageCount });
            }
            return list;
        }

        private static PF_PHYSICAL_MEMORY_RANGE[] PfiQueryMemoryRanges()
        {
            uint headerSize = (uint)Marshal.SizeOf<PF_MEMORY_RANGE_INFO>();
            int entrySize = Marshal.SizeOf<PF_PHYSICAL_MEMORY_RANGE>();

            uint bufferSize = (uint)(headerSize + 64 * entrySize);

            var superfetchInfo = new SUPERFETCH_INFORMATION();
            IntPtr sfPtr = Marshal.AllocHGlobal(Marshal.SizeOf<SUPERFETCH_INFORMATION>());
            IntPtr rangesPtr = Marshal.AllocHGlobal((int)bufferSize);

            try
            {
                for (int i = 0; i < (int)bufferSize; i++)
                    Marshal.WriteByte(rangesPtr, i, 0);

                Marshal.WriteInt32(rangesPtr, 0, 2);

                PfiBuildSuperfetchInfo(
                    ref superfetchInfo,
                    rangesPtr,
                    bufferSize,
                    SUPERFETCH_INFORMATION_CLASS.SuperfetchMemoryRangesQuery);

                Marshal.StructureToPtr(superfetchInfo, sfPtr, false);
                int sfSize = Marshal.SizeOf(superfetchInfo);

                Data.NTSTATUS status = NtQuerySystemInformation(
                    (uint)79,
                    sfPtr,
                    sfSize,
                    out int resultLength);

                if (status == Data.NTSTATUS.InfoLengthMismatch ||
                    status == Data.NTSTATUS.BufferTooSmall)
                {
                    Marshal.FreeHGlobal(rangesPtr);
                    bufferSize = (uint)resultLength;
                    rangesPtr = Marshal.AllocHGlobal((int)bufferSize);

                    for (int i = 0; i < (int)bufferSize; i++)
                        Marshal.WriteByte(rangesPtr, i, 0);

                    Marshal.WriteInt32(rangesPtr, 0, 1); // Version = 1

                    PfiBuildSuperfetchInfo(
                        ref superfetchInfo,
                        rangesPtr,
                        bufferSize,
                        SUPERFETCH_INFORMATION_CLASS.SuperfetchMemoryRangesQuery);

                    Marshal.StructureToPtr(superfetchInfo, sfPtr, false);

                    status = NtQuerySystemInformation(
                        (uint)79,
                        sfPtr,
                        sfSize,
                        out resultLength);

                    Console.WriteLine($"Second call: {status}  resultLength={resultLength}");
                }

                if (status != Data.NTSTATUS.Success)
                    throw new InvalidOperationException($"Failure querying memory ranges! NTSTATUS: {status}");

                var header = Marshal.PtrToStructure<PF_MEMORY_RANGE_INFO>(rangesPtr);
                Console.WriteLine($"RangeCount = {header.RangeCount}");

                var results = new PF_PHYSICAL_MEMORY_RANGE[header.RangeCount];
                for (int i = 0; i < header.RangeCount; i++)
                {
                    IntPtr entry = IntPtr.Add(rangesPtr, (int)headerSize + i * entrySize);
                    results[i] = Marshal.PtrToStructure<PF_PHYSICAL_MEMORY_RANGE>(entry);
                }
                return results;
            }
            finally
            {
                Marshal.FreeHGlobal(sfPtr);
                Marshal.FreeHGlobal(rangesPtr);
            }
        }
    }
}
