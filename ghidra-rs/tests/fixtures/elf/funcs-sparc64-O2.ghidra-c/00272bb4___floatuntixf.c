
/* WARNING: Removing unreachable block (ram,0x00272be0) */
/* WARNING: Removing unreachable block (ram,0x00272c0c) */
/* WARNING: Removing unreachable block (ram,0x00272bb4) */
/* WARNING: Removing unreachable block (ram,0x00272ca4) */
/* WARNING: Removing unreachable block (ram,0x00272bd4) */
/* WARNING: Removing unreachable block (ram,0x00272c2c) */

ulonglong * __floatuntixf(ulonglong *param_1,undefined8 param_2,ulonglong param_3,ulonglong param_4)

{
  uint uVar1;
  ulonglong uVar2;
  short sVar3;
  ulonglong uVar4;
  
  if (param_4 == 0 && param_3 == 0) {
    *(undefined2 *)(param_1 + 1) = 0;
    *param_1 = 0;
    return param_1;
  }
  uVar2 = param_4;
  __clzdi2();
  uVar4 = param_3;
  __clzdi2();
  uVar2 = uVar2 + 0x40;
  if (param_3 != 0) {
    uVar2 = uVar4;
  }
  if ((uint)(uVar2 ^ 0x7f) < 0x40) {
    __ashlti3(param_3,param_4,(uVar2 ^ 0x40) & 0x7f);
    sVar3 = (short)param_3;
  }
  else {
    uVar1 = (byte)(&_LCPI299_0)[(param_3 & -param_3) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_4 != 0) {
      uVar1 = (uint)(byte)(&_LCPI299_0)[(param_4 & -param_4) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar4 = (uVar2 ^ 0x3f) & 0x7f;
    __lshrti3(param_3,param_4,uVar4);
    param_3 = param_3 + (param_4 + 1 == 0);
    sVar3 = (short)((param_3 & 0xfffe) >> 1);
    param_4 = (param_4 + 1 >> 1 | param_3 << 0x3f) & ~(ulonglong)(uVar1 == (uint)uVar4);
  }
  *(ushort *)(param_1 + 1) = ((ushort)(uVar2 ^ 0x7f) & 0xff) + sVar3 + 0x3fff;
  *param_1 = param_4 | 0x8000000000000000;
  return param_1;
}

