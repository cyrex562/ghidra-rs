
/* WARNING: Removing unreachable block (ram,0x002739c8) */
/* WARNING: Removing unreachable block (ram,0x002738e4) */
/* WARNING: Removing unreachable block (ram,0x00273910) */
/* WARNING: Removing unreachable block (ram,0x00273904) */
/* WARNING: Removing unreachable block (ram,0x0027394c) */

ulonglong __floatuntisf(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  if (param_2 == 0 && param_1 == 0) {
    fzeros();
    return param_1;
  }
  uVar1 = param_2;
  __clzdi2();
  uVar2 = param_1;
  __clzdi2();
  uVar1 = uVar1 + 0x40;
  if (param_1 != 0) {
    uVar1 = uVar2;
  }
  if ((uint)(uVar1 ^ 0x7f) < 0x18) {
    uVar2 = param_2 << (0x17U - (char)(uVar1 ^ 0x7f) & 0x1f) ^ 0x800000;
  }
  else {
    uVar3 = (byte)(&_LCPI307_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_2 != 0) {
      uVar3 = (uint)(byte)(&_LCPI307_0)[(param_2 & -param_2) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar2 = 0x67 - uVar1 & 0x7f;
    __lshrti3(param_1,param_2,uVar2);
    uVar2 = ((param_2 ^ 0x1000000) + 1 & 0xffffffff) >> 1 & ~(ulonglong)(uVar3 == (uint)uVar2);
  }
  return uVar2 + (-uVar1 - 2 & 0xff) * 0x800000;
}

