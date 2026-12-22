
/* WARNING: Removing unreachable block (ram,0x004784a8) */
/* WARNING: Removing unreachable block (ram,0x00478374) */
/* WARNING: Removing unreachable block (ram,0x004783e4) */
/* WARNING: Removing unreachable block (ram,0x004783d8) */
/* WARNING: Removing unreachable block (ram,0x0047842c) */

ulonglong __floattidf(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  
  if (param_2 == 0 && param_1 == 0) {
    fzerod();
    return param_1;
  }
  uVar3 = param_1;
  if ((longlong)param_1 < 0) {
    uVar3 = -(param_1 + (param_2 != 0));
  }
  uVar1 = param_2;
  if ((longlong)param_1 < 0) {
    uVar1 = -param_2;
  }
  uVar5 = uVar1;
  __clzdi2();
  uVar2 = uVar3;
  __clzdi2();
  uVar5 = uVar5 + 0x40;
  if (uVar3 != 0) {
    uVar5 = uVar2;
  }
  uVar2 = uVar5 ^ 0x7f;
  if ((uint)uVar2 < 0x35) {
    uVar3 = uVar1 << (0x34U - (char)uVar2 & 0x3f) ^ 0x10000000000000;
  }
  else {
    uVar4 = (byte)(&_LCPI323_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_2 != 0) {
      uVar4 = (uint)(byte)(&_LCPI323_0)[(param_2 & -param_2) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar5 = 0x4a - uVar5 & 0x7f;
    __lshrti3(uVar3,uVar1,uVar5);
    uVar3 = (uVar1 ^ 0x20000000000000) + 1 >> 1 & ~(ulonglong)(uVar4 == (uint)uVar5);
  }
  return ((uVar2 & 0xff) << 0x34) + uVar3 + 0x3ff0000000000000 | param_1 & 0x8000000000000000;
}

