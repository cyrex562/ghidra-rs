
/* WARNING: Removing unreachable block (ram,0x00279a5c) */
/* WARNING: Removing unreachable block (ram,0x00279b14) */
/* WARNING: Removing unreachable block (ram,0x00279ab0) */

ulonglong __fixdfti(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar3 = (uint)(param_1 >> 0x34) & 0x7ff;
  uVar2 = 0;
  if (0x3fe < uVar3) {
    if (uVar3 - 0x47e < 0xffffff81) {
      return (longlong)param_1 >> 0x3f ^ 0x7fffffffffffffff;
    }
    uVar2 = param_1 & 0xfffffffffffff | 0x10000000000000;
    if (uVar3 < 0x433) {
      uVar1 = 0;
      uVar2 = uVar2 >> (0x33U - (char)(param_1 >> 0x34) & 0x3f);
    }
    else {
      uVar1 = 0;
      __ashlti3(0,uVar2,(param_1 >> 0x34) + 0x4d & 0x7f);
    }
    uVar2 = -(uVar1 + (uVar2 != 0));
    if (-1 < (longlong)param_1) {
      uVar2 = uVar1;
    }
  }
  return uVar2;
}

