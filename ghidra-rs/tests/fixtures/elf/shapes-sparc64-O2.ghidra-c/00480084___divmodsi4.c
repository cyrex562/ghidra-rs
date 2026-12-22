
/* WARNING: Removing unreachable block (ram,0x00480084) */
/* WARNING: Removing unreachable block (ram,0x004800c8) */

longlong __divmodsi4(uint param_1,uint param_2,int *param_3)

{
  uint uVar1;
  int iVar2;
  
  uVar1 = (int)(param_2 ^ param_1) >> 0x1f;
  iVar2 = (((param_1 ^ (int)param_1 >> 0x1f) - ((int)param_1 >> 0x1f)) /
           ((param_2 ^ (int)param_2 >> 0x1f) - ((int)param_2 >> 0x1f)) ^ uVar1) - uVar1;
  *param_3 = param_1 - iVar2 * param_2;
  return (longlong)iVar2;
}

