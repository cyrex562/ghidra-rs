
ulong128 __fixsfti(float param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  bool bVar6;
  ulonglong uVar7;
  
  uVar5 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar5 < 0x7f) {
    return (ulong128)ZEXT816(0);
  }
  if (uVar5 - 0xfe < 0xffffff81) {
    return CONCAT88(-(ulonglong)((uint)param_1 >> 0x1f) ^ 0x7fffffffffffffff,
                    ~-(ulonglong)((uint)param_1 >> 0x1f));
  }
  uVar2 = (uint)param_1 & 0x7fffff | 0x800000;
  uVar1 = ((uint)param_1 >> 0x17) + 0x6a;
  bVar6 = (uVar1 & 0x40) == 0;
  uVar7 = (ulonglong)uVar2 << ((ulonglong)(uVar1 & 0x7f) & 0x3f);
  uVar3 = uVar7;
  if (bVar6) {
    uVar3 = (ulonglong)((uVar2 >> 1) >> ((ulonglong)~uVar1 & 0x3f));
  }
  uVar4 = 0;
  if (bVar6) {
    uVar4 = uVar7;
  }
  uVar7 = (ulonglong)(uVar2 >> (ulonglong)(0x16 - ((uint)param_1 >> 0x17) & 0x1f));
  if (0x95 < uVar5) {
    uVar7 = uVar4;
  }
  uVar4 = 0;
  if (0x95 < uVar5) {
    uVar4 = uVar3;
  }
  if (0x7fffffff < (uint)param_1) {
    uVar4 = -(uVar4 + (uVar7 != 0));
    uVar7 = -uVar7;
  }
  return CONCAT88(uVar4,uVar7);
}

