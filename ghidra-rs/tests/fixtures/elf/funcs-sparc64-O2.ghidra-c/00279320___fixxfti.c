
/* WARNING: Removing unreachable block (ram,0x002793b8) */
/* WARNING: Removing unreachable block (ram,0x00279320) */
/* WARNING: Removing unreachable block (ram,0x002793e0) */
/* WARNING: Removing unreachable block (ram,0x0027938c) */
/* WARNING: Removing unreachable block (ram,0x00279344) */

ulonglong __fixxfti(longlong param_1,uint param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar3 = param_2 & 0x7fff;
  if (uVar3 < 0x3fff) {
    return 0;
  }
  if (0x407d < uVar3) {
    return (longlong)((int)(param_2 << 0x10) >> 0x1f) ^ 0x7fffffffffffffff;
  }
  if (uVar3 < 0x403e) {
    uVar1 = 0;
    __lshrti3(0,param_1,0x3e - uVar3 & 0x7f);
    uVar1 = uVar1 & 0xffff;
  }
  else {
    uVar1 = 0;
    __ashlti3(0,param_1,uVar3 + 0x42 & 0x7f);
  }
  uVar2 = -(uVar1 + (param_1 != 0));
  if (-1 < (int)(param_2 << 0x10) >> 0x10) {
    uVar2 = uVar1;
  }
  return uVar2;
}

