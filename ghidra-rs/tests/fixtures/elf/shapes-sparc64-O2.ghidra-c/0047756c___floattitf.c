
/* WARNING: Removing unreachable block (ram,0x004775dc) */
/* WARNING: Removing unreachable block (ram,0x0047760c) */
/* WARNING: Removing unreachable block (ram,0x0047756c) */
/* WARNING: Removing unreachable block (ram,0x004776bc) */
/* WARNING: Removing unreachable block (ram,0x004775d0) */
/* WARNING: Removing unreachable block (ram,0x00477640) */

undefined8 * __floattitf(undefined8 local_res7ef,ulonglong param_2,ulonglong param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  if (param_3 == 0 && param_2 == 0) {
    return &_LCPI315_0;
  }
  uVar3 = param_2;
  if ((longlong)param_2 < 0) {
    uVar3 = -(param_2 + (param_3 != 0));
  }
  uVar1 = param_3;
  if ((longlong)param_2 < 0) {
    uVar1 = -param_3;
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
  if ((uint)uVar2 < 0x71) {
    __ashlti3(uVar3,uVar1,0x70 - uVar2 & 0x7f);
    uVar3 = uVar3 ^ 0x1000000000000;
  }
  else {
    uVar4 = (byte)(&_LCPI315_1)[(param_2 & -param_2) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_3 != 0) {
      uVar4 = (uint)(byte)(&_LCPI315_1)[(param_3 & -param_3) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar5 = 0xe - uVar5 & 0x7f;
    __lshrti3(uVar3,uVar1,uVar5);
    uVar6 = (uVar3 ^ 0x2000000000000) + (ulonglong)(uVar1 + 1 == 0);
    uVar3 = uVar6 >> 1;
    uVar1 = (uVar1 + 1 >> 1 | uVar6 << 0x3f) & ~(ulonglong)(uVar4 == (uint)uVar5);
  }
  *(ulonglong *)((ulonglong)&local_res7ef | 8) = uVar1;
  return (undefined8 *)
         (((uVar2 & 0xff) << 0x30) + uVar3 + 0x3fff000000000000 | param_2 & 0x8000000000000000);
}

