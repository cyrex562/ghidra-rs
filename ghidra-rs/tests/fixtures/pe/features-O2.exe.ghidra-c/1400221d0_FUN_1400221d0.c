
ulonglong FUN_1400221d0(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  char cVar5;
  ulonglong uVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  ushort uVar10;
  uint uVar11;
  byte bVar12;
  ulonglong in_XMM0_Qa;
  
  uVar1 = *param_1;
  uVar2 = param_1[1];
  if (uVar1 == 0 && uVar2 == 0) {
    return 0;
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
  bVar7 = (byte)lVar4 ^ 0x3f | 0x40;
  if (uVar2 != 0) {
    bVar7 = (byte)lVar3 ^ 0x3f;
  }
  bVar12 = bVar7 ^ 0x7f;
  if (bVar12 < 0xb) {
    uVar10 = (ushort)((int)uVar1 << (10 - bVar12 & 0x1f)) ^ 0x400;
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
    bVar9 = 0x74 - bVar7;
    uVar11 = (uint)(uVar2 >> (bVar9 & 0x3f));
    if ((bVar9 & 0x40) == 0) {
      uVar11 = (uint)(uVar1 >> (bVar9 & 0x3f)) | (uint)(uVar2 << 0x40 - (bVar9 & 0x3f));
    }
    if (0xf < bVar12) {
      return in_XMM0_Qa & 0xffffffffffff0000 | 0x7c00;
    }
    uVar10 = ~(ushort)(bVar8 == (bVar9 & 0x7f)) & (ushort)(((uVar11 ^ 0x800) + 1 & 0xffff) >> 1);
  }
  return in_XMM0_Qa & 0xffffffffffff0000 |
         (ulonglong)(ushort)(uVar10 + (ushort)(byte)(0x8e - bVar7) * 0x400);
}

