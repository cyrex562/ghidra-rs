
ulong128 __fixhfti(float2 param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  bool bVar6;
  ulonglong uVar7;
  
  uVar5 = (ushort)param_1 >> 10 & 0x1f;
  if (uVar5 < 0xf) {
    return (ulong128)ZEXT816(0);
  }
  if (uVar5 == 0x1f) {
    uVar4 = (longlong)((ulonglong)(uint)(int)(short)param_1 << 0x20) >> 0x2f;
    return CONCAT88(uVar4 ^ 0x7fffffffffffffff,~uVar4);
  }
  uVar1 = uVar5 + 0x67;
  uVar2 = (ushort)param_1 & 0x3ff | 0x400;
  bVar6 = (uVar1 & 0x40) == 0;
  uVar7 = (ulonglong)uVar2 << ((ulonglong)(uVar1 & 0x7f) & 0x3f);
  uVar4 = uVar7;
  if (bVar6) {
    uVar4 = (ulonglong)((uVar2 >> 1) >> ((ulonglong)~uVar1 & 0x3f));
  }
  uVar3 = 0;
  if (bVar6) {
    uVar3 = uVar7;
  }
  uVar7 = (ulonglong)(uVar2 >> (ulonglong)(9 - ((ushort)param_1 >> 10) & 0xf));
  if (0x18 < uVar5) {
    uVar7 = uVar3;
  }
  uVar3 = 0;
  if (0x18 < uVar5) {
    uVar3 = uVar4;
  }
  if (0x7fffffff < (uint)(int)(short)param_1) {
    uVar3 = -(uVar3 + (uVar7 != 0));
    uVar7 = -uVar7;
  }
  return CONCAT88(uVar3,uVar7);
}

