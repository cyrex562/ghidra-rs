
/* WARNING: Removing unreachable block (ram,0x00273ff8) */
/* WARNING: Removing unreachable block (ram,0x00273f1c) */
/* WARNING: Removing unreachable block (ram,0x00273f48) */
/* WARNING: Removing unreachable block (ram,0x00273f3c) */
/* WARNING: Removing unreachable block (ram,0x00273f7c) */

longlong __floatuntihf(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  if (param_2 == 0 && param_1 == 0) {
    return 0;
  }
  uVar2 = param_2;
  __clzdi2();
  uVar3 = param_1;
  __clzdi2();
  uVar2 = uVar2 + 0x40;
  if (param_1 != 0) {
    uVar2 = uVar3;
  }
  uVar4 = (uint)(uVar2 ^ 0x7f);
  if (uVar4 < 0xb) {
    uVar3 = param_2 << (10U - (char)(uVar2 ^ 0x7f) & 0xf) ^ 0x400;
  }
  else {
    uVar1 = (byte)(&_LCPI311_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_2 != 0) {
      uVar1 = (uint)(byte)(&_LCPI311_0)[(param_2 & -param_2) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar3 = 0x74 - uVar2 & 0x7f;
    __lshrti3(param_1,param_2,uVar3);
    if (0xf < (uVar4 & 0xff)) {
      return 0x7c00;
    }
    uVar3 = ((param_2 ^ 0x800) + 1 & 0xfffe) >> 1 & ~(ulonglong)(uVar1 == (uint)uVar3);
  }
  return uVar3 + (-0x72 - uVar2) * 0x400;
}

