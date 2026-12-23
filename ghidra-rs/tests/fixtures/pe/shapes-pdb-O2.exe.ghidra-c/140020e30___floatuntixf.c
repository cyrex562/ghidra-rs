
undefined1 __cdecl __floatuntixf(float10 *param_1,ulong128 *param_2)

{
  longlong lVar1;
  longlong lVar2;
  char cVar3;
  byte bVar4;
  uint uVar5;
  ushort uVar6;
  short sVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  byte bVar10;
  byte bVar11;
  ulonglong uVar12;
  
  uVar9 = (ulonglong)*param_2;
  uVar8 = *(ulonglong *)((longlong)param_2 + 8);
  if (uVar9 == 0 && uVar8 == 0) {
    uVar9 = 0;
    sVar7 = 0;
  }
  else {
    lVar1 = 0x3f;
    if (uVar8 != 0) {
      for (; uVar8 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    lVar2 = 0x3f;
    if (uVar9 != 0) {
      for (; uVar9 >> lVar2 == 0; lVar2 = lVar2 + -1) {
      }
    }
    uVar5 = (uint)(byte)((byte)lVar2 ^ 0x3f | 0x40);
    if (uVar8 != 0) {
      uVar5 = (uint)lVar1 ^ 0x3f;
    }
    bVar10 = (byte)uVar5 ^ 0x7f;
    if (bVar10 < 0x40) {
      bVar4 = (byte)uVar5 ^ 0x40;
      uVar6 = (ushort)(uVar8 << (bVar4 & 0x3f)) | (ushort)(uVar9 >> 0x40 - (bVar4 & 0x3f));
      uVar9 = uVar9 << (bVar4 & 0x3f);
      if ((bVar4 & 0x40) != 0) {
        uVar6 = (ushort)uVar9;
        uVar9 = 0;
      }
    }
    else {
      cVar3 = '\0';
      for (uVar12 = uVar8; (uVar12 & 1) == 0; uVar12 = uVar12 >> 1 | 0x8000000000000000) {
        cVar3 = cVar3 + '\x01';
      }
      bVar4 = cVar3 + 0x40;
      lVar1 = 0;
      if (uVar9 != 0) {
        for (; (uVar9 >> lVar1 & 1) == 0; lVar1 = lVar1 + 1) {
        }
      }
      if (uVar9 != 0) {
        bVar4 = (byte)lVar1;
      }
      bVar11 = (byte)(uVar5 ^ 0x3f);
      uVar9 = uVar9 >> (bVar11 & 0x3f) | uVar8 << 0x40 - (bVar11 & 0x3f);
      uVar8 = uVar8 >> (bVar11 & 0x3f);
      if (((uVar5 ^ 0x3f) & 0x40) == 0) {
        uVar12 = uVar8;
      }
      else {
        uVar12 = 0;
        uVar9 = uVar8;
      }
      uVar12 = uVar12 + (0xfffffffffffffffe < uVar9);
      uVar6 = (ushort)((uVar12 & 0xffff) >> 1);
      uVar9 = ~(ulonglong)(bVar4 == (bVar11 & 0x7f)) & (uVar12 << 0x3f | uVar9 + 1 >> 1);
    }
    sVar7 = uVar6 + bVar10 + 0x3fff;
    uVar9 = uVar9 | 0x8000000000000000;
  }
  *(ulonglong *)param_1 = uVar9;
  *(short *)((longlong)param_1 + 8) = sVar7;
  return (char)param_1;
}

