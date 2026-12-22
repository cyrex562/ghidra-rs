
/* WARNING: Removing unreachable block (ram,0x00480c64) */
/* WARNING: Removing unreachable block (ram,0x00480c88) */

longlong __ucmpdi2(ulonglong param_1,ulonglong param_2)

{
  return (longlong)(int)(((uint)(param_2 < param_1) - (uint)(param_1 < param_2)) + 1);
}

