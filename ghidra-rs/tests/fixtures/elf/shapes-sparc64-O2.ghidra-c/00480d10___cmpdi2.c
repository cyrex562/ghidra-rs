
/* WARNING: Removing unreachable block (ram,0x00480d10) */
/* WARNING: Removing unreachable block (ram,0x00480d34) */

longlong __cmpdi2(longlong param_1,longlong param_2)

{
  return (longlong)(int)(((uint)(param_2 < param_1) - (uint)(param_1 < param_2)) + 1);
}

