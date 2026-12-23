
ulonglong FUN_1400341c0(byte *param_1,longlong *param_2,uint param_3,byte param_4)

{
  byte bVar1;
  byte bVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  longlong lVar6;
  ulonglong uVar7;
  int iVar8;
  byte *pbVar9;
  byte *pbVar10;
  longlong lVar11;
  longlong lVar12;
  byte *pbVar13;
  ulonglong uVar14;
  bool bVar15;
  bool bVar16;
  
  if (param_4 == 1) {
    lVar12 = 1;
    bVar16 = false;
    pbVar13 = param_1;
  }
  else {
    uVar5 = 3 - param_4;
    uVar7 = (ulonglong)uVar5;
    if ((int)uVar5 < (int)(param_3 & 0xfffffffe)) {
      uVar7 = (ulonglong)(int)(3 - (uint)param_4);
      do {
        bVar16 = param_1[uVar7] != 0;
        if (bVar16) break;
        uVar7 = uVar7 + 2;
      } while ((longlong)uVar7 < (longlong)(int)(param_3 & 0xfffffffe));
    }
    else {
      bVar16 = false;
    }
    param_3 = (uint)uVar7 ^ 1;
    pbVar13 = param_1 + (param_4 & 1);
    lVar12 = 2;
  }
  pbVar9 = param_1 + (int)param_3;
  bVar3 = true;
  for (; pbVar13 < pbVar9; pbVar13 = pbVar13 + lVar12) {
    bVar1 = *pbVar13;
    if (((&DAT_1400fd560)[bVar1] & 1) == 0) {
      if (bVar1 == 0x2b) {
        pbVar13 = pbVar13 + lVar12;
      }
      else if (bVar1 == 0x2d) {
        pbVar13 = pbVar13 + lVar12;
        bVar3 = false;
      }
      break;
    }
  }
  pbVar10 = pbVar13;
  if (pbVar13 < pbVar9) {
    do {
      if (*pbVar10 != 0x30) break;
      pbVar10 = pbVar10 + lVar12;
    } while (pbVar10 < pbVar9);
  }
  if (pbVar10 < pbVar9) {
    lVar11 = 0;
    lVar6 = 0;
    do {
      bVar15 = (byte)(pbVar10[lVar11] - 0x30) < 10;
      if (!bVar15) break;
      lVar6 = (ulonglong)pbVar10[lVar11] + lVar6 * 10 + -0x30;
      lVar11 = lVar11 + lVar12;
    } while (pbVar10 + lVar11 < pbVar9);
    uVar5 = (uint)lVar11;
    if (lVar6 < 0) {
      lVar6 = 0x7fffffffffffffff;
      lVar11 = -0x8000000000000000;
      goto LAB_14003430a;
    }
  }
  else {
    uVar5 = 0;
    bVar15 = true;
    lVar6 = 0;
  }
  lVar11 = -lVar6;
LAB_14003430a:
  if (bVar3) {
    lVar11 = lVar6;
  }
  *param_2 = lVar11;
  if ((uVar5 != 0) || (uVar7 = 0xffffffff, pbVar13 != pbVar10)) {
    if (bVar15 || bVar16 != false) {
      uVar7 = (ulonglong)bVar16;
    }
    else {
      pbVar13 = pbVar10 + uVar5;
      do {
        if (((&DAT_1400fd560)[*pbVar13] & 1) == 0) {
          uVar7 = 1;
          goto LAB_14003435b;
        }
        pbVar13 = pbVar13 + lVar12;
      } while (pbVar13 < pbVar9);
      uVar7 = 0;
    }
  }
LAB_14003435b:
  uVar4 = (int)lVar12 * 0x13;
  if (uVar4 <= uVar5) {
    if (uVar4 < uVar5) {
      lVar12 = -0x8000000000000000;
      if (bVar3) {
        lVar12 = 0x7fffffffffffffff;
      }
      *param_2 = lVar12;
      uVar7 = 2;
    }
    else {
      uVar14 = 0;
      pbVar13 = pbVar10;
      do {
        bVar1 = *pbVar13;
        bVar2 = (&DAT_1400fe907)[uVar14];
        if (bVar1 != bVar2) break;
        pbVar13 = pbVar13 + lVar12;
        bVar16 = uVar14 < 0x11;
        uVar14 = uVar14 + 1;
      } while (bVar16);
      if (bVar1 == bVar2) {
        iVar8 = (char)pbVar10[lVar12 * 0x12] + -0x38;
      }
      else {
        iVar8 = ((int)(char)bVar1 - (int)(char)bVar2) * 10;
      }
      if (-1 < iVar8) {
        lVar12 = -0x8000000000000000;
        if (bVar3) {
          lVar12 = 0x7fffffffffffffff;
        }
        *param_2 = lVar12;
        if (bVar3) {
          uVar7 = 3;
        }
        if (iVar8 != 0) {
          uVar7 = 2;
        }
      }
    }
  }
  return uVar7;
}

