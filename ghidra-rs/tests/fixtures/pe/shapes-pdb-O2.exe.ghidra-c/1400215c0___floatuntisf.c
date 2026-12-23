
float __cdecl __floatuntisf(ulong128 *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  char cVar5;
  ulonglong uVar6;
  uint uVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  
  uVar1 = (ulonglong)*param_1;
  uVar2 = *(ulonglong *)((longlong)param_1 + 8);
  if (uVar1 == 0 && uVar2 == 0) {
    return 0.0;
  }
  lVar3 = 0x3f;
  if (uVar2 != 0) {
    for (; uVar2 >> lVar3 == 0; lVar3 = lVar3 + -1) {
    }
  }
  lVar4 = 0x3f;
  if (uVar1 != 0) {
    for (; uVar1 >> lVar4 == 0; lVar4 = lVar4 + -1) {
    }
  }
  bVar10 = (byte)lVar4 ^ 0x3f | 0x40;
  if (uVar2 != 0) {
    bVar10 = (byte)lVar3 ^ 0x3f;
  }
  if ((bVar10 ^ 0x7f) < 0x18) {
    uVar7 = (int)*param_1 << (0x17 - (bVar10 ^ 0x7f) & 0x1f) ^ 0x800000;
  }
  else {
    cVar5 = '\0';
    for (uVar6 = uVar2; (uVar6 & 1) == 0; uVar6 = uVar6 >> 1 | 0x8000000000000000) {
      cVar5 = cVar5 + '\x01';
    }
    bVar8 = cVar5 + 0x40;
    lVar3 = 0;
    if (uVar1 != 0) {
      for (; (uVar1 >> lVar3 & 1) == 0; lVar3 = lVar3 + 1) {
      }
    }
    if (uVar1 != 0) {
      bVar8 = (byte)lVar3;
    }
    bVar9 = 0x67 - bVar10;
    uVar7 = (uint)(uVar2 >> (bVar9 & 0x3f));
    if ((bVar9 & 0x40) == 0) {
      uVar7 = (uint)(uVar1 >> (bVar9 & 0x3f)) | (uint)(uVar2 << 0x40 - (bVar9 & 0x3f));
    }
    uVar7 = ~(uint)(bVar8 == (bVar9 & 0x7f)) & (uVar7 ^ 0x1000000) + 1 >> 1;
  }
  return (float)((uint)(byte)(-bVar10 - 2) * 0x800000 + uVar7);
}

