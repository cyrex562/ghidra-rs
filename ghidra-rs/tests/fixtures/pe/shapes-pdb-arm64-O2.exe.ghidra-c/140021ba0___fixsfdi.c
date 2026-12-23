
long64 __fixsfdi(float param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar4 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar4 < 0x7f) {
    return 0;
  }
  if (uVar4 - 0xbe < 0xffffffc1) {
    return -(ulonglong)((uint)param_1 >> 0x1f) ^ 0x7fffffffffffffff;
  }
  uVar1 = (uint)param_1 & 0x7fffff | 0x800000;
  uVar3 = (ulonglong)(uVar1 >> (ulonglong)(0x16 - ((uint)param_1 >> 0x17) & 0x1f));
  if (0x95 < uVar4) {
    uVar3 = (ulonglong)uVar1 << ((ulonglong)(((uint)param_1 >> 0x17) + 0x2a) & 0x3f);
  }
  uVar2 = -uVar3;
  if (-1 < (int)param_1) {
    uVar2 = uVar3;
  }
  return uVar2;
}

