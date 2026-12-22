
/* WARNING: Removing unreachable block (ram,0x00273388) */
/* WARNING: Removing unreachable block (ram,0x00273294) */
/* WARNING: Removing unreachable block (ram,0x002732c0) */
/* WARNING: Removing unreachable block (ram,0x002732b4) */
/* WARNING: Removing unreachable block (ram,0x0027330c) */

ulonglong __floatuntidf(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  if (param_2 == 0 && param_1 == 0) {
    fzerod();
    return param_1;
  }
  uVar2 = param_2;
  __clzdi2();
  uVar3 = param_1;
  __clzdi2();
  uVar2 = uVar2 + 0x40;
  if (param_1 != 0) {
    uVar2 = uVar3;
  }
  uVar3 = uVar2 ^ 0x7f;
  if ((uint)uVar3 < 0x35) {
    uVar2 = param_2 << (0x34U - (char)uVar3 & 0x3f) ^ 0x10000000000000;
  }
  else {
    uVar1 = (byte)(&_LCPI303_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_2 != 0) {
      uVar1 = (uint)(byte)(&_LCPI303_0)[(param_2 & -param_2) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar2 = 0x4a - uVar2 & 0x7f;
    __lshrti3(param_1,param_2,uVar2);
    uVar2 = (param_2 ^ 0x20000000000000) + 1 >> 1 & ~(ulonglong)(uVar1 == (uint)uVar2);
  }
  return ((uVar3 & 0xff) << 0x34) + uVar2 + 0x3ff0000000000000;
}

