
ulonglong FUN_14002e040(ulonglong *param_1,ulonglong *param_2)

{
  longlong lVar1;
  byte bVar3;
  byte bVar2;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  uint uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  uint uVar16;
  undefined4 uVar17;
  undefined4 uVar18;
  
  uVar6 = *param_2;
  uVar13 = param_2[1];
  uVar17 = (undefined4)*param_1;
  uVar18 = *(undefined4 *)((longlong)param_1 + 4);
  uVar5 = *param_1;
  uVar8 = param_1[1];
  uVar9 = uVar8 & 0x7fffffffffffffff;
  uVar4 = uVar13 & 0x7fffffffffffffff;
  if ((uVar9 + 0x8001000000000000 < 0x8001000000000000 || uVar9 < (uVar5 == 0)) ||
     (uVar4 + 0x8001000000000000 < 0x8001000000000000 || uVar4 < (uVar6 == 0))) {
    if (0x7ffeffffffffffff < uVar9 && (ulonglong)(uVar5 == 0) <= uVar9 + 0x8001000000000000) {
      return uVar5;
    }
    if (0x7ffeffffffffffff < uVar4 && (ulonglong)(uVar6 == 0) <= uVar4 + 0x8001000000000000) {
      return uVar6;
    }
    if (uVar9 == 0x7fff000000000000 && uVar5 == 0) {
      if ((uVar13 ^ uVar8) == 0x8000000000000000 && uVar6 == uVar5) {
        uVar17 = 0;
        uVar18 = 0;
      }
      return CONCAT44(uVar18,uVar17);
    }
    if (uVar4 == 0x7fff000000000000 && uVar6 == 0) {
      return *param_2;
    }
    if (uVar5 == 0 && uVar9 == 0) {
      if (uVar4 == 0 && uVar6 == 0) {
        return uVar6 & uVar5;
      }
      return *param_2;
    }
    if (uVar6 == 0 && uVar4 == 0) {
      return *param_1;
    }
  }
  uVar14 = uVar8;
  uVar12 = uVar5;
  uVar15 = uVar13;
  if (uVar9 < uVar4 || uVar9 - uVar4 < (ulonglong)(uVar5 < uVar6)) {
    uVar14 = uVar13;
    uVar12 = uVar6;
    uVar15 = uVar8;
    uVar6 = uVar5;
  }
  uVar16 = (ushort)(uVar15 >> 0x30) & 0x7fff;
  uVar5 = uVar14 & 0xffffffffffff;
  uVar11 = (ushort)(uVar14 >> 0x30) & 0x7fff;
  if ((uVar14 & 0x7fff000000000000) == 0) {
    lVar10 = 0x3f;
    if (uVar5 != 0) {
      for (; uVar5 >> lVar10 == 0; lVar10 = lVar10 + -1) {
      }
    }
    lVar1 = 0x3f;
    if (uVar12 != 0) {
      for (; uVar12 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    bVar2 = ((byte)lVar1 ^ 0x3f) + 0x40;
    if (uVar5 != 0) {
      bVar2 = (byte)lVar10 ^ 0x3f;
    }
    bVar2 = bVar2 - 0xf;
    uVar4 = uVar12 >> 0x40 - (bVar2 & 0x3f);
    uVar9 = uVar12 << (bVar2 & 0x3f);
    uVar12 = uVar9;
    uVar5 = uVar5 << (bVar2 & 0x3f) | uVar4;
    if ((bVar2 & 0x40) != 0) {
      uVar12 = 0;
      uVar5 = uVar9;
    }
    uVar11 = 1 - bVar2;
  }
  uVar4 = uVar15 & 0xffffffffffff;
  if ((uVar15 & 0x7fff000000000000) == 0) {
    uVar15 = uVar15 & 0xffffffffffff;
    lVar10 = 0x3f;
    if (uVar15 != 0) {
      for (; uVar15 >> lVar10 == 0; lVar10 = lVar10 + -1) {
      }
    }
    lVar1 = 0x3f;
    if (uVar6 != 0) {
      for (; uVar6 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    bVar2 = ((byte)lVar1 ^ 0x3f) + 0x40;
    if (uVar15 != 0) {
      bVar2 = (byte)lVar10 ^ 0x3f;
    }
    bVar2 = bVar2 - 0xf;
    uVar4 = uVar6 >> 0x40 - (bVar2 & 0x3f);
    uVar9 = uVar6 << (bVar2 & 0x3f);
    uVar6 = uVar9;
    uVar4 = uVar15 << (bVar2 & 0x3f) | uVar4;
    if ((bVar2 & 0x40) != 0) {
      uVar6 = 0;
      uVar4 = uVar9;
    }
    uVar16 = 1 - bVar2;
  }
  uVar9 = uVar6 << 3;
  uVar6 = uVar4 << 3 | uVar6 >> 0x3d | 0x8000000000000;
  uVar16 = uVar11 - uVar16;
  if (uVar16 != 0) {
    if (uVar16 < 0x80) {
      bVar3 = (byte)uVar16;
      bVar2 = -bVar3;
      uVar14 = uVar9 << (bVar2 & 0x3f);
      uVar15 = uVar14;
      uVar4 = uVar6 << (bVar2 & 0x3f) | uVar9 >> 0x40 - (bVar2 & 0x3f);
      if ((bVar2 & 0x40) != 0) {
        uVar15 = 0;
        uVar4 = uVar14;
      }
      uVar14 = uVar6 << 0x40 - (bVar3 & 0x3f);
      uVar7 = uVar6 >> (bVar3 & 0x3f);
      uVar6 = uVar7;
      uVar9 = uVar9 >> (bVar3 & 0x3f) | uVar14;
      if ((uVar16 & 0x40) != 0) {
        uVar6 = 0;
        uVar9 = uVar7;
      }
      uVar9 = uVar9 | (uVar15 != 0 || uVar4 != 0);
    }
    else {
      uVar9 = 1;
      uVar6 = 0;
    }
  }
  uVar4 = uVar12 * 8;
  uVar5 = uVar5 << 3 | uVar12 >> 0x3d | 0x8000000000000;
  if ((longlong)(uVar13 ^ uVar8) < 0) {
    uVar13 = uVar4 - uVar9;
    uVar8 = (uVar5 - uVar6) - (ulonglong)(uVar4 < uVar9);
    if (uVar5 == uVar6 && uVar4 == uVar9) {
      return 0;
    }
    if (uVar8 >> 0x33 == 0) {
      lVar10 = 0x3f;
      if (uVar8 != 0) {
        for (; uVar8 >> lVar10 == 0; lVar10 = lVar10 + -1) {
        }
      }
      lVar1 = 0x3f;
      if (uVar13 != 0) {
        for (; uVar13 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      uVar16 = (uint)lVar1 ^ 0x3f | 0x40;
      if (uVar8 != 0) {
        uVar16 = (uint)lVar10 ^ 0x3f;
      }
      uVar16 = uVar16 - 0xc;
      bVar2 = (byte)uVar16 & 0x3f;
      uVar6 = uVar13 >> 0x40 - bVar2;
      uVar5 = uVar13 << ((byte)uVar16 & 0x3f);
      uVar13 = uVar5;
      uVar8 = uVar8 << bVar2 | uVar6;
      if ((uVar16 & 0x40) != 0) {
        uVar13 = 0;
        uVar8 = uVar5;
      }
      uVar11 = uVar11 - uVar16;
      goto LAB_14002e363;
    }
  }
  else {
    uVar13 = uVar4 + uVar9;
    uVar8 = uVar6 + uVar5 + (ulonglong)CARRY8(uVar4,uVar9);
    if ((uVar8 >> 0x34 & 1) != 0) {
      uVar13 = uVar13 >> 1 | uVar8 << 0x3f | (ulonglong)((uint)uVar9 & 1);
      uVar8 = uVar8 >> 1;
      uVar11 = uVar11 + 1;
    }
  }
  if (0x7ffe < (int)uVar11) {
    return 0;
  }
LAB_14002e363:
  if ((int)uVar11 < 1) {
    bVar2 = 4 - (char)uVar11;
    uVar6 = uVar8 >> (bVar2 & 0x3f);
    if ((bVar2 & 0x40) == 0) {
      uVar6 = uVar13 >> (bVar2 & 0x3f) | uVar8 << 0x40 - (bVar2 & 0x3f);
    }
  }
  else {
    uVar11 = (uint)uVar13 & 7;
    lVar10 = (ulonglong)(4 < uVar11) + (uVar13 >> 3 | uVar8 << 0x3d);
    uVar6 = (ulonglong)((uint)(uVar11 == 4) & (uint)lVar10) + lVar10;
  }
  return uVar6;
}

