
ulong128 __fixdfti(double param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  bool bVar4;
  uint uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  
  uVar7 = (uint)((ulonglong)param_1 >> 0x20);
  uVar5 = uVar7 >> 0x14 & 0x7ff;
  if (uVar5 < 0x3ff) {
    return (ulong128)ZEXT816(0);
  }
  if (uVar5 - 0x47e < 0xffffff81) {
    return CONCAT88((longlong)param_1 >> 0x3f ^ 0x7fffffffffffffff,~((longlong)param_1 >> 0x3f));
  }
  uVar6 = (ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000;
  uVar7 = uVar7 >> 0x14;
  uVar1 = uVar7 + 0x4d;
  bVar4 = (uVar1 & 0x40) == 0;
  uVar8 = uVar6 << ((ulonglong)(uVar1 & 0x7f) & 0x3f);
  uVar2 = uVar8;
  if (bVar4) {
    uVar2 = (uVar6 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
  }
  uVar3 = 0;
  if (bVar4) {
    uVar3 = uVar8;
  }
  uVar6 = uVar6 >> ((ulonglong)(0x33 - uVar7) & 0x3f);
  if (0x432 < uVar5) {
    uVar6 = uVar3;
  }
  uVar8 = 0;
  if (0x432 < uVar5) {
    uVar8 = uVar2;
  }
  if (0x7fffffffffffffff < (ulonglong)param_1) {
    uVar8 = -(uVar8 + (uVar6 != 0));
    uVar6 = -uVar6;
  }
  return CONCAT88(uVar8,uVar6);
}

