
ulonglong FUN_14001e180(ulonglong param_1,ulonglong param_2)

{
  short sVar1;
  ushort uVar2;
  byte bVar3;
  int iVar4;
  ushort uVar5;
  ushort uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  ulonglong uVar14;
  
  uVar10 = (uint)param_1 & 0xffff;
  uVar6 = (ushort)param_1;
  uVar12 = (uint)param_2 & 0xffff;
  uVar9 = (uint)param_1 & 0x7fff;
  uVar11 = (uint)param_2 & 0x7fff;
  uVar5 = (ushort)uVar11;
  uVar2 = (ushort)param_2;
  if ((uVar11 - 0x7c00 & 0xffff) < 0x8401 || (uVar9 - 0x7c00 & 0xffff) < 0x8401) {
    if (0x7c00 < uVar9) {
      return param_2 & 0xffffffffffff0000 | (ulonglong)(uVar6 | 0x200);
    }
    if (0x7c00 < uVar11) {
      return param_2 & 0xffffffffffff0000 | (ulonglong)(uVar2 | 0x200);
    }
    if (uVar9 == 0x7c00) {
      uVar5 = 0x7e00;
      if (!SBORROW2(0,uVar2 ^ uVar6)) {
        uVar5 = uVar6;
      }
      return param_2 & 0xffffffffffff0000 | (ulonglong)uVar5;
    }
    if (uVar11 == 0x7c00) {
      return param_2;
    }
    if ((ushort)uVar9 == 0) {
      if (uVar5 == 0) {
        return param_2 & 0xffffffffffff0000 | (ulonglong)(uVar2 & uVar6);
      }
      return param_2;
    }
    param_2 = param_1;
    if (uVar5 == 0) {
      return param_1;
    }
  }
  uVar11 = uVar10;
  if ((ushort)uVar9 < uVar5) {
    uVar11 = uVar12;
    uVar12 = uVar10;
  }
  uVar9 = uVar11 >> 10 & 0x1f;
  uVar7 = uVar12 >> 10 & 0x1f;
  uVar10 = uVar11 & 0x3ff;
  uVar12 = uVar12 & 0x3ff;
  if (uVar9 == 0) {
    sVar1 = 0xf;
    if ((ushort)uVar10 != 0) {
      for (; (ushort)((ushort)uVar10 >> sVar1) == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar3 = ((byte)sVar1 ^ 0xf) + 0x1b;
    uVar10 = uVar10 << (bVar3 & 0x1f);
    uVar9 = 1 - (bVar3 & 0x1f);
  }
  if (uVar7 == 0) {
    sVar1 = 0xf;
    if ((ushort)uVar12 != 0) {
      for (; (ushort)((ushort)uVar12 >> sVar1) == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar3 = ((byte)sVar1 ^ 0xf) + 0x1b;
    uVar12 = uVar12 << (bVar3 & 0x1f);
    uVar7 = 1 - (bVar3 & 0x1f);
  }
  uVar5 = (ushort)uVar11 & 0x8000;
  uVar11 = uVar10 << 3 | 0x2000;
  uVar13 = uVar12 << 3 | 0x2000;
  uVar7 = uVar9 - uVar7;
  if (uVar7 == 0) {
    uVar8 = uVar13;
  }
  else {
    uVar8 = 1;
    if (uVar7 < 0x10) {
      uVar8 = (uVar12 << 3 & 0xffff | 0x2000) >> ((byte)uVar7 & 0x1f) |
              (uint)((short)(uVar13 << (-(byte)uVar7 & 0xf)) != 0);
    }
  }
  if ((short)(uVar2 ^ uVar6) < 0) {
    uVar14 = 0;
    uVar2 = (short)uVar11 - (short)uVar8;
    uVar11 = CONCAT22((short)((uVar10 << 3) >> 0x10),uVar2);
    if (uVar2 == 0) {
      return 0;
    }
    param_2 = 0;
    if (0x1fff < uVar2) goto LAB_14001e3a7;
    uVar6 = 0xf;
    if (uVar2 != 0) {
      for (; uVar2 >> uVar6 == 0; uVar6 = uVar6 - 1) {
      }
    }
    iVar4 = (uVar6 ^ 0xf) - 2;
    uVar11 = uVar11 << ((byte)iVar4 & 0x1f);
    uVar9 = uVar9 - iVar4;
  }
  else {
    uVar11 = uVar11 + uVar8;
    if ((uVar11 & 0x4000) != 0) {
      uVar11 = (uVar11 & 0xffff) >> 1 | uVar8 & 1;
      uVar9 = uVar9 + 1;
    }
LAB_14001e3a7:
    uVar14 = param_2;
    if (0x1e < (int)uVar9) {
      uVar5 = uVar5 | 0x7c00;
      goto LAB_14001e3fe;
    }
  }
  if (0 < (int)uVar9) {
    uVar2 = (ushort)uVar11 & 7;
    uVar6 = ((uVar5 | (ushort)(uVar9 << 10) | (ushort)(uVar11 >> 3) & 0x3ff) + 1) -
            (ushort)(uVar2 < 5);
    return uVar14 & 0xffffffffffff0000 | (ulonglong)(ushort)((uVar2 == 4 & uVar6) + uVar6);
  }
  uVar5 = uVar5 | (ushort)((uVar11 & 0xffff) >> (4U - (char)uVar9 & 0x1f));
LAB_14001e3fe:
  return uVar14 & 0xffffffffffff0000 | (ulonglong)uVar5;
}

