
/* WARNING: Removing unreachable block (ram,0x0027d4d8) */
/* WARNING: Removing unreachable block (ram,0x0027d510) */

longlong __divsi3(uint param_1,uint param_2)

{
  uint uVar1;
  
  uVar1 = (int)(param_2 ^ param_1) >> 0x1f;
  return (longlong)
         (int)((((param_1 ^ (int)param_1 >> 0x1f) - ((int)param_1 >> 0x1f)) /
                ((param_2 ^ (int)param_2 >> 0x1f) - ((int)param_2 >> 0x1f)) ^ uVar1) - uVar1);
}

