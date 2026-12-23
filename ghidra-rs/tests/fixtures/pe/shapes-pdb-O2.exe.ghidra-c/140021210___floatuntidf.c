
double __cdecl __floatuntidf(ulong128 *param_1)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong lVar3;
  char cVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  uVar9 = (ulonglong)*param_1;
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  if (uVar9 == 0 && uVar1 == 0) {
    return 0.0;
  }
  lVar2 = 0x3f;
  if (uVar1 != 0) {
    for (; uVar1 >> lVar2 == 0; lVar2 = lVar2 + -1) {
    }
  }
  lVar3 = 0x3f;
  if (uVar9 != 0) {
    for (; uVar9 >> lVar3 == 0; lVar3 = lVar3 + -1) {
    }
  }
  bVar6 = (byte)lVar3 ^ 0x3f | 0x40;
  if (uVar1 != 0) {
    bVar6 = (byte)lVar2 ^ 0x3f;
  }
  bVar7 = bVar6 ^ 0x7f;
  if (bVar7 < 0x35) {
    uVar9 = uVar9 << (0x34 - bVar7 & 0x3f) ^ 0x10000000000000;
  }
  else {
    cVar4 = '\0';
    for (uVar8 = uVar1; (uVar8 & 1) == 0; uVar8 = uVar8 >> 1 | 0x8000000000000000) {
      cVar4 = cVar4 + '\x01';
    }
    bVar5 = cVar4 + 0x40;
    lVar2 = 0;
    if (uVar9 != 0) {
      for (; (uVar9 >> lVar2 & 1) == 0; lVar2 = lVar2 + 1) {
      }
    }
    if (uVar9 != 0) {
      bVar5 = (byte)lVar2;
    }
    bVar6 = 0x4a - bVar6;
    uVar8 = uVar1 >> (bVar6 & 0x3f);
    if ((bVar6 & 0x40) == 0) {
      uVar8 = uVar9 >> (bVar6 & 0x3f) | uVar1 << 0x40 - (bVar6 & 0x3f);
    }
    uVar9 = ~(ulonglong)(bVar5 == (bVar6 & 0x7f)) & (uVar8 ^ 0x20000000000000) + 1 >> 1;
  }
  return (double)(((ulonglong)bVar7 << 0x34) + 0x3ff0000000000000 + uVar9);
}

