
/* WARNING: Removing unreachable block (ram,0x00010894) */
/* WARNING: Removing unreachable block (ram,0x000108b4) */

undefined8 shifts(int param_1,uint param_2,byte param_3)

{
  int iVar1;
  
  iVar1 = param_2 << (param_3 & 7);
  return CONCAT44(iVar1,(param_2 >> (param_3 & 0x1f)) + param_1 * 8 + (param_1 >> (param_3 & 0x1f))
                        + iVar1);
}

