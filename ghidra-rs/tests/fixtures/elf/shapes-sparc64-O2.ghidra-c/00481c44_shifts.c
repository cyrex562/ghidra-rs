
/* WARNING: Removing unreachable block (ram,0x00481c44) */
/* WARNING: Removing unreachable block (ram,0x00481c6c) */

longlong shifts(int param_1,ulonglong param_2,byte param_3)

{
  return (longlong)
         ((int)((param_2 & 0xffffffff) >> (param_3 & 0x1f)) + param_1 * 8 +
          (param_1 >> (param_3 & 0x1f)) + (int)(param_2 << (param_3 & 7)));
}

