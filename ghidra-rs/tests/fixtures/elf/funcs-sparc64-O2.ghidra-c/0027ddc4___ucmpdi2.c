
/* WARNING: Removing unreachable block (ram,0x0027ddc4) */
/* WARNING: Removing unreachable block (ram,0x0027dde8) */

longlong __ucmpdi2(ulonglong param_1,ulonglong param_2)

{
  return (longlong)(int)(((uint)(param_2 < param_1) - (uint)(param_1 < param_2)) + 1);
}

