
/* WARNING: Removing unreachable block (ram,0x0047539c) */
/* WARNING: Removing unreachable block (ram,0x004753cc) */
/* WARNING: Removing unreachable block (ram,0x00475370) */
/* WARNING: Removing unreachable block (ram,0x00475480) */
/* WARNING: Removing unreachable block (ram,0x00475390) */
/* WARNING: Removing unreachable block (ram,0x00475404) */

undefined8 * __floatuntitf(undefined8 local_res7ef,ulonglong param_2,ulonglong param_3)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  if (param_3 == 0 && param_2 == 0) {
    return &_LCPI295_0;
  }
  uVar2 = param_3;
  __clzdi2();
  uVar3 = param_2;
  __clzdi2();
  uVar2 = uVar2 + 0x40;
  if (param_2 != 0) {
    uVar2 = uVar3;
  }
  uVar3 = uVar2 ^ 0x7f;
  if ((uint)uVar3 < 0x71) {
    __ashlti3(param_2,param_3,0x70 - uVar3 & 0x7f);
    param_2 = param_2 ^ 0x1000000000000;
  }
  else {
    uVar1 = (byte)(&_LCPI295_1)[(param_2 & -param_2) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_3 != 0) {
      uVar1 = (uint)(byte)(&_LCPI295_1)[(param_3 & -param_3) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar4 = 0xe - uVar2 & 0x7f;
    __lshrti3(param_2,param_3,uVar4);
    uVar2 = (param_2 ^ 0x2000000000000) + (ulonglong)(param_3 + 1 == 0);
    param_2 = uVar2 >> 1;
    param_3 = (param_3 + 1 >> 1 | uVar2 << 0x3f) & ~(ulonglong)(uVar1 == (uint)uVar4);
  }
  *(ulonglong *)((ulonglong)&local_res7ef | 8) = param_3;
  return (undefined8 *)(((uVar3 & 0xff) << 0x30) + param_2 + 0x3fff000000000000);
}

