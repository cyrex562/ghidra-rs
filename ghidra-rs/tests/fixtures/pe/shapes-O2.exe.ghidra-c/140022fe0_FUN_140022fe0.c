
ulonglong FUN_140022fe0(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  char cVar5;
  ushort uVar6;
  ulonglong uVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  uint uVar11;
  ushort uVar12;
  ulonglong uVar13;
  byte bVar14;
  ulonglong in_XMM0_Qa;
  
  uVar1 = *param_1;
  uVar2 = param_1[1];
  if (uVar1 == 0 && uVar2 == 0) {
    return 0;
  }
  uVar7 = (longlong)uVar2 >> 0x3f;
  uVar13 = (uVar1 ^ uVar7) - uVar7;
  uVar7 = ((uVar2 ^ uVar7) - uVar7) - (ulonglong)((uVar1 ^ uVar7) < uVar7);
  lVar3 = 0x3f;
  if (uVar7 != 0) {
    for (; uVar7 >> lVar3 == 0; lVar3 = lVar3 + -1) {
    }
  }
  lVar4 = 0x3f;
  if (uVar13 != 0) {
    for (; uVar13 >> lVar4 == 0; lVar4 = lVar4 + -1) {
    }
  }
  bVar10 = (byte)lVar4 ^ 0x3f | 0x40;
  if (uVar7 != 0) {
    bVar10 = (byte)lVar3 ^ 0x3f;
  }
  bVar14 = bVar10 ^ 0x7f;
  uVar6 = (ushort)((uint)(uVar2 >> 0x3f) << 0xf);
  if (bVar14 < 0xb) {
    uVar12 = (ushort)((int)uVar13 << (10 - bVar14 & 0x1f)) ^ 0x400;
  }
  else {
    cVar5 = '\0';
    for (; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x8000000000000000) {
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
    bVar9 = 0x74 - bVar10;
    uVar11 = (uint)(uVar7 >> (bVar9 & 0x3f));
    if ((bVar9 & 0x40) == 0) {
      uVar11 = (uint)(uVar13 >> (bVar9 & 0x3f)) | (uint)(uVar7 << 0x40 - (bVar9 & 0x3f));
    }
    if (0xf < bVar14) {
      uVar6 = uVar6 | 0x7c00;
      goto LAB_1400230c6;
    }
    uVar12 = ~(ushort)(bVar8 == (bVar9 & 0x7f)) & (ushort)(((uVar11 ^ 0x800) + 1 & 0xffff) >> 1);
  }
  uVar6 = uVar6 | uVar12 + (ushort)(byte)(0x8e - bVar10) * 0x400;
LAB_1400230c6:
  return in_XMM0_Qa & 0xffffffffffff0000 | (ulonglong)uVar6;
}

