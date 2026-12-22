
/* WARNING: Removing unreachable block (ram,0x0027ddf0) */
/* WARNING: Removing unreachable block (ram,0x0027de14) */

longlong __ucmpsi2(uint param_1,uint param_2)

{
  return (longlong)
         (int)(((uint)(param_1 >= param_2 && param_1 != param_2) - (uint)(param_1 < param_2)) + 1);
}

