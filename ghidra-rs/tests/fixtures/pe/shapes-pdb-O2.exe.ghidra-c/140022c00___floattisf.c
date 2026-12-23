
float __cdecl __floattisf(ulong128 *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  char cVar5;
  ulonglong uVar6;
  byte bVar7;
  byte bVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  byte bVar12;
  
  uVar1 = (ulonglong)*param_1;
  uVar2 = *(ulonglong *)((longlong)param_1 + 8);
  if (uVar1 == 0 && uVar2 == 0) {
    return 0.0;
  }
  uVar6 = (longlong)uVar2 >> 0x3f;
  uVar10 = (uVar1 ^ uVar6) - uVar6;
  uVar11 = ((uVar2 ^ uVar6) - uVar6) - (ulonglong)((uVar1 ^ uVar6) < uVar6);
  uVar6 = uVar2 >> 0x20;
  lVar3 = 0x3f;
  if (uVar11 != 0) {
    for (; uVar11 >> lVar3 == 0; lVar3 = lVar3 + -1) {
    }
  }
  lVar4 = 0x3f;
  if (uVar10 != 0) {
    for (; uVar10 >> lVar4 == 0; lVar4 = lVar4 + -1) {
    }
  }
  bVar12 = (byte)lVar4 ^ 0x3f | 0x40;
  if (uVar11 != 0) {
    bVar12 = (byte)lVar3 ^ 0x3f;
  }
  if ((bVar12 ^ 0x7f) < 0x18) {
    uVar9 = (int)uVar10 << (0x17 - (bVar12 ^ 0x7f) & 0x1f) ^ 0x800000;
  }
  else {
    cVar5 = '\0';
    for (; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x8000000000000000) {
      cVar5 = cVar5 + '\x01';
    }
    bVar7 = cVar5 + 0x40;
    lVar3 = 0;
    if (uVar1 != 0) {
      for (; (uVar1 >> lVar3 & 1) == 0; lVar3 = lVar3 + 1) {
      }
    }
    if (uVar1 != 0) {
      bVar7 = (byte)lVar3;
    }
    bVar8 = 0x67 - bVar12;
    uVar9 = (uint)(uVar11 >> (bVar8 & 0x3f));
    if ((bVar8 & 0x40) == 0) {
      uVar9 = (uint)(uVar10 >> (bVar8 & 0x3f)) | (uint)(uVar11 << 0x40 - (bVar8 & 0x3f));
    }
    uVar9 = ~(uint)(bVar7 == (bVar8 & 0x7f)) & (uVar9 ^ 0x1000000) + 1 >> 1;
  }
  return (float)((uint)(byte)(-bVar12 - 2) * 0x800000 + uVar9 | (uint)uVar6 & 0x80000000);
}

