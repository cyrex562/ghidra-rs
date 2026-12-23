
undefined1 __cdecl __floattixf(float10 *param_1,ulong128 *param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong lVar3;
  char cVar4;
  ulonglong uVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  ulonglong uVar9;
  ushort uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  
  uVar12 = (ulonglong)*param_2;
  uVar1 = *(ulonglong *)((longlong)param_2 + 8);
  if (uVar12 == 0 && uVar1 == 0) {
    uVar11 = 0;
    uVar10 = 0;
  }
  else {
    uVar9 = (longlong)uVar1 >> 0x3f;
    uVar11 = (uVar12 ^ uVar9) - uVar9;
    uVar9 = ((uVar1 ^ uVar9) - uVar9) - (ulonglong)((uVar12 ^ uVar9) < uVar9);
    lVar2 = 0x3f;
    if (uVar9 != 0) {
      for (; uVar9 >> lVar2 == 0; lVar2 = lVar2 + -1) {
      }
    }
    lVar3 = 0x3f;
    if (uVar11 != 0) {
      for (; uVar11 >> lVar3 == 0; lVar3 = lVar3 + -1) {
      }
    }
    bVar6 = (byte)lVar3 ^ 0x3f | 0x40;
    if (uVar9 != 0) {
      bVar6 = (byte)lVar2 ^ 0x3f;
    }
    if ((bVar6 ^ 0x7f) < 0x40) {
      bVar7 = bVar6 ^ 0x40;
      uVar10 = (ushort)(uVar9 << (bVar7 & 0x3f)) | (ushort)(uVar11 >> 0x40 - (bVar7 & 0x3f));
      uVar11 = uVar11 << (bVar7 & 0x3f);
      if ((bVar7 & 0x40) != 0) {
        uVar10 = (ushort)uVar11;
        uVar11 = 0;
      }
    }
    else {
      cVar4 = '\0';
      for (uVar5 = uVar1; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x8000000000000000) {
        cVar4 = cVar4 + '\x01';
      }
      bVar7 = cVar4 + 0x40;
      lVar2 = 0;
      if (uVar12 != 0) {
        for (; (uVar12 >> lVar2 & 1) == 0; lVar2 = lVar2 + 1) {
        }
      }
      if (uVar12 != 0) {
        bVar7 = (byte)lVar2;
      }
      bVar8 = bVar6 ^ 0x3f;
      uVar12 = uVar11 >> (bVar8 & 0x3f) | uVar9 << 0x40 - (bVar8 & 0x3f);
      uVar9 = uVar9 >> (bVar8 & 0x3f);
      if ((bVar8 & 0x40) == 0) {
        uVar11 = uVar9;
      }
      else {
        uVar11 = 0;
        uVar12 = uVar9;
      }
      uVar11 = uVar11 + (0xfffffffffffffffe < uVar12);
      uVar10 = (ushort)((uVar11 & 0xffff) >> 1);
      uVar11 = ~(ulonglong)(bVar7 == (bVar8 & 0x7f)) & (uVar11 << 0x3f | uVar12 + 1 >> 1);
    }
    uVar10 = (ushort)((longlong)uVar1 >> 0x3f) & 0x8000 | (bVar6 ^ 0x7f) + uVar10 + 0x3fff;
    uVar11 = uVar11 | 0x8000000000000000;
  }
  *(ulonglong *)param_1 = uVar11;
  *(ushort *)((longlong)param_1 + 8) = uVar10;
  return (char)param_1;
}

