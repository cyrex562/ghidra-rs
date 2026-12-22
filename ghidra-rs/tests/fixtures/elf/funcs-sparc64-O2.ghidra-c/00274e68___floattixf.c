
/* WARNING: Removing unreachable block (ram,0x00274ecc) */
/* WARNING: Removing unreachable block (ram,0x00274ef8) */
/* WARNING: Removing unreachable block (ram,0x00274e68) */
/* WARNING: Removing unreachable block (ram,0x00274f90) */
/* WARNING: Removing unreachable block (ram,0x00274ec0) */
/* WARNING: Removing unreachable block (ram,0x00274f18) */

ulonglong * __floattixf(ulonglong *param_1,undefined8 param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  short sVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  
  if (param_4 == 0 && param_3 == 0) {
    *(undefined2 *)(param_1 + 1) = 0;
    *param_1 = 0;
    return param_1;
  }
  uVar4 = param_3;
  if ((longlong)param_3 < 0) {
    uVar4 = -(param_3 + (param_4 != 0));
  }
  uVar3 = param_4;
  if ((longlong)param_3 < 0) {
    uVar3 = -param_4;
  }
  uVar1 = uVar3;
  __clzdi2();
  uVar6 = uVar4;
  __clzdi2();
  uVar1 = uVar1 + 0x40;
  if (uVar4 != 0) {
    uVar1 = uVar6;
  }
  if ((uint)(uVar1 ^ 0x7f) < 0x40) {
    __ashlti3(uVar4,uVar3,(uVar1 ^ 0x40) & 0x7f);
    sVar2 = (short)uVar4;
  }
  else {
    uVar5 = (byte)(&_LCPI319_0)[(param_3 & -param_3) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_4 != 0) {
      uVar5 = (uint)(byte)(&_LCPI319_0)[(param_4 & -param_4) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar6 = (uVar1 ^ 0x3f) & 0x7f;
    __lshrti3(uVar4,uVar3,uVar6);
    uVar4 = uVar4 + (uVar3 + 1 == 0);
    sVar2 = (short)((uVar4 & 0xfffe) >> 1);
    uVar3 = (uVar3 + 1 >> 1 | uVar4 << 0x3f) & ~(ulonglong)(uVar5 == (uint)uVar6);
  }
  *(ushort *)(param_1 + 1) =
       ((ushort)(uVar1 ^ 0x7f) & 0xff) + sVar2 + 0x3fff |
       (ushort)((longlong)param_3 >> 0x3f) & 0x8000;
  *param_1 = uVar3 | 0x8000000000000000;
  return param_1;
}

