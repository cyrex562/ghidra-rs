
/* WARNING: Removing unreachable block (ram,0x0027629c) */
/* WARNING: Removing unreachable block (ram,0x0027618c) */
/* WARNING: Removing unreachable block (ram,0x002761ec) */
/* WARNING: Removing unreachable block (ram,0x002761e0) */
/* WARNING: Removing unreachable block (ram,0x00276220) */

ulonglong __floattihf(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  if (param_2 == 0 && param_1 == 0) {
    return 0;
  }
  uVar5 = param_1;
  if ((longlong)param_1 < 0) {
    uVar5 = -(param_1 + (param_2 != 0));
  }
  uVar3 = param_2;
  if ((longlong)param_1 < 0) {
    uVar3 = -param_2;
  }
  uVar7 = (longlong)param_1 >> 0x3f & 0xffff8000;
  uVar2 = uVar3;
  __clzdi2();
  uVar6 = uVar5;
  __clzdi2();
  uVar2 = uVar2 + 0x40;
  if (uVar5 != 0) {
    uVar2 = uVar6;
  }
  uVar4 = (uint)(uVar2 ^ 0x7f);
  if (uVar4 < 0xb) {
    uVar5 = uVar3 << (10U - (char)(uVar2 ^ 0x7f) & 0xf) ^ 0x400;
  }
  else {
    uVar1 = (byte)(&_LCPI331_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_2 != 0) {
      uVar1 = (uint)(byte)(&_LCPI331_0)[(param_2 & -param_2) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar6 = 0x74 - uVar2 & 0x7f;
    __lshrti3(uVar5,uVar3,uVar6);
    if (0xf < (uVar4 & 0xff)) {
      return uVar7 | 0x7c00;
    }
    uVar5 = ((uVar3 ^ 0x800) + 1 & 0xfffe) >> 1 & ~(ulonglong)(uVar1 == (uint)uVar6);
  }
  return uVar5 + (-0x72 - uVar2) * 0x400 | uVar7;
}

