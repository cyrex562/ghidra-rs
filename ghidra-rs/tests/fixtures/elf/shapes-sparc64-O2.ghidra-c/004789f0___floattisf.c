
/* WARNING: Removing unreachable block (ram,0x00478b08) */
/* WARNING: Removing unreachable block (ram,0x004789f0) */
/* WARNING: Removing unreachable block (ram,0x00478a50) */
/* WARNING: Removing unreachable block (ram,0x00478a44) */
/* WARNING: Removing unreachable block (ram,0x00478a8c) */

ulonglong __floattisf(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  
  if (param_2 == 0 && param_1 == 0) {
    fzeros();
    return param_1;
  }
  uVar3 = param_1;
  if ((longlong)param_1 < 0) {
    uVar3 = -(param_1 + (param_2 != 0));
  }
  uVar2 = param_2;
  if ((longlong)param_1 < 0) {
    uVar2 = -param_2;
  }
  uVar1 = uVar2;
  __clzdi2();
  uVar5 = uVar3;
  __clzdi2();
  uVar1 = uVar1 + 0x40;
  if (uVar3 != 0) {
    uVar1 = uVar5;
  }
  if ((uint)(uVar1 ^ 0x7f) < 0x18) {
    uVar3 = uVar2 << (0x17U - (char)(uVar1 ^ 0x7f) & 0x1f) ^ 0x800000;
  }
  else {
    uVar4 = (byte)(&_LCPI327_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] + 0x40;
    if (param_2 != 0) {
      uVar4 = (uint)(byte)(&_LCPI327_0)[(param_2 & -param_2) * 0x218a392cd3d5dbf >> 0x3a];
    }
    uVar5 = 0x67 - uVar1 & 0x7f;
    __lshrti3(uVar3,uVar2,uVar5);
    uVar3 = ((uVar2 ^ 0x1000000) + 1 & 0xffffffff) >> 1 & ~(ulonglong)(uVar4 == (uint)uVar5);
  }
  return uVar3 + (-uVar1 - 2 & 0xff) * 0x800000 | param_1 >> 0x20 & 0x80000000;
}

