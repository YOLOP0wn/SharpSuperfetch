using System;
using System.Runtime.InteropServices;

namespace SharpSuperfetch
{
    internal class Program
    {
        [DllImport("ntdll.dll")]
        public static extern int RtlAdjustPrivilege(int Privilege, bool Enable, bool CurrentThread, out bool WasEnabled);

        static void Main(string[] args)
        {
            RtlAdjustPrivilege(13, true, false, out _);

            var mm = Superfetch.Snapshot();

            ulong myVirtualAddress = 0xFFFFE50422A67080; //VA addr (here EPROCESS)

            ulong physicalAddress = mm.Translate(myVirtualAddress);
            Console.WriteLine($"PA = {physicalAddress:X}");
        }
    }
}
