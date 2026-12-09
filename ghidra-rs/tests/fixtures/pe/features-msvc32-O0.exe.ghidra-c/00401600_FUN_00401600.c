
uint __cdecl FUN_00401600(uint param_1)

{
  return (uint)((byte)param_1 & 7) | (uint)((byte)param_1 >> 3 & 1) << 3 |
         (uint)((byte)param_1 >> 4) << 4 | (param_1 >> 0x10) << 8;
}

