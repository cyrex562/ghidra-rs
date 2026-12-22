
/* WARNING: Removing unreachable block (ram,0x00480be4) */
/* WARNING: Removing unreachable block (ram,0x00480c08) */

longlong __cmpsi2(int param_1,int param_2)

{
  return (longlong)(int)(((uint)(param_2 < param_1) - (uint)(param_1 < param_2)) + 1);
}

