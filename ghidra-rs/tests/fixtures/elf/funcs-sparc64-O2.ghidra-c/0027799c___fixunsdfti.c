
/* WARNING: Removing unreachable block (ram,0x0027799c) */
/* WARNING: Removing unreachable block (ram,0x00277a44) */
/* WARNING: Removing unreachable block (ram,0x00277a30) */

undefined8 __fixunsdfti(ulonglong param_1)

{
  undefined8 uVar1;
  uint uVar2;
  
  uVar1 = 0;
  if (-1 < (longlong)param_1) {
    uVar2 = (uint)(param_1 >> 0x34) & 0x7ff;
    if ((0x3fe < uVar2) && (uVar1 = 0xffffffffffffffff, 0xffffff7f < uVar2 - 0x47f)) {
      if (uVar2 < 0x433) {
        return 0;
      }
      uVar1 = 0;
      __ashlti3(0,param_1 & 0xfffffffffffff | 0x10000000000000,(param_1 >> 0x34) + 0x4d & 0x7f);
    }
  }
  return uVar1;
}

