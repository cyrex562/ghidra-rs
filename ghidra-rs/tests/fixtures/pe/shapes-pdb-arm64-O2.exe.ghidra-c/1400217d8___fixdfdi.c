
long64 __fixdfdi(double param_1)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  
  uVar3 = (uint)((ulonglong)param_1 >> 0x20);
  uVar2 = uVar3 >> 0x14 & 0x7ff;
  if (uVar2 < 0x3ff) {
    return 0;
  }
  if (uVar2 - 0x43e < 0xffffffc1) {
    return (longlong)param_1 >> 0x3f ^ 0x7fffffffffffffff;
  }
  uVar4 = (ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000;
  uVar3 = uVar3 >> 0x14;
  uVar1 = uVar4 >> ((ulonglong)(0x33 - uVar3) & 0x3f);
  if (0x432 < uVar2) {
    uVar1 = uVar4 << ((ulonglong)(uVar3 + 0xd) & 0x3f);
  }
  uVar4 = -uVar1;
  if (-1 < (longlong)param_1) {
    uVar4 = uVar1;
  }
  return uVar4;
}

