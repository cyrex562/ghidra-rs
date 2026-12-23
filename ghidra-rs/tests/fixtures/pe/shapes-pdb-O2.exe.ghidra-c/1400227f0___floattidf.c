
double __cdecl __floattidf(ulong128 *param_1)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong lVar3;
  char cVar4;
  ulonglong uVar5;
  byte bVar6;
  byte bVar7;
  ulonglong uVar8;
  byte bVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  
  uVar11 = (ulonglong)*param_1;
  uVar1 = *(ulonglong *)((longlong)param_1 + 8);
  if (uVar11 == 0 && uVar1 == 0) {
    return 0.0;
  }
  uVar5 = (longlong)uVar1 >> 0x3f;
  uVar8 = (uVar11 ^ uVar5) - uVar5;
  uVar10 = ((uVar1 ^ uVar5) - uVar5) - (ulonglong)((uVar11 ^ uVar5) < uVar5);
  uVar5 = uVar1 & 0x8000000000000000;
  lVar2 = 0x3f;
  if (uVar10 != 0) {
    for (; uVar10 >> lVar2 == 0; lVar2 = lVar2 + -1) {
    }
  }
  lVar3 = 0x3f;
  if (uVar8 != 0) {
    for (; uVar8 >> lVar3 == 0; lVar3 = lVar3 + -1) {
    }
  }
  bVar7 = (byte)lVar3 ^ 0x3f | 0x40;
  if (uVar10 != 0) {
    bVar7 = (byte)lVar2 ^ 0x3f;
  }
  bVar9 = bVar7 ^ 0x7f;
  if (bVar9 < 0x35) {
    uVar11 = uVar8 << (0x34 - bVar9 & 0x3f) ^ 0x10000000000000;
  }
  else {
    cVar4 = '\0';
    for (; (uVar1 & 1) == 0; uVar1 = uVar1 >> 1 | 0x8000000000000000) {
      cVar4 = cVar4 + '\x01';
    }
    bVar6 = cVar4 + 0x40;
    lVar2 = 0;
    if (uVar11 != 0) {
      for (; (uVar11 >> lVar2 & 1) == 0; lVar2 = lVar2 + 1) {
      }
    }
    if (uVar11 != 0) {
      bVar6 = (byte)lVar2;
    }
    bVar7 = 0x4a - bVar7;
    uVar11 = uVar10 >> (bVar7 & 0x3f);
    if ((bVar7 & 0x40) == 0) {
      uVar11 = uVar8 >> (bVar7 & 0x3f) | uVar10 << 0x40 - (bVar7 & 0x3f);
    }
    uVar11 = ~(ulonglong)(bVar6 == (bVar7 & 0x7f)) & (uVar11 ^ 0x20000000000000) + 1 >> 1;
  }
  return (double)(((ulonglong)bVar9 << 0x34) + 0x3ff0000000000000 + uVar11 | uVar5);
}

