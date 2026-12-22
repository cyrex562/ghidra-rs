
/* WARNING: Removing unreachable block (ram,0x00480c90) */
/* WARNING: Removing unreachable block (ram,0x00480cb4) */

longlong __ucmpsi2(uint param_1,uint param_2)

{
  return (longlong)
         (int)(((uint)(param_1 >= param_2 && param_1 != param_2) - (uint)(param_1 < param_2)) + 1);
}

