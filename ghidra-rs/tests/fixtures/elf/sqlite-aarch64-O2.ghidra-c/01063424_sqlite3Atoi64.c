
uint sqlite3Atoi64(byte *param_1,long *param_2,uint param_3,uint param_4)

{
  byte *pbVar1;
  long lVar2;
  byte bVar3;
  uint uVar4;
  bool bVar5;
  bool bVar6;
  uint uVar7;
  uint uVar8;
  byte *pbVar9;
  byte *pbVar10;
  int iVar11;
  ulong uVar12;
  long lVar13;
  
  if ((param_4 & 0xff) == 1) {
    uVar7 = 0;
    uVar8 = 1;
    pbVar9 = param_1;
  }
  else {
    uVar7 = 3 - (param_4 & 0xff);
    uVar12 = (ulong)uVar7;
    if ((int)uVar7 < (int)(param_3 & 0xfffffffe)) {
      uVar12 = (ulong)(int)uVar7;
      do {
        uVar7 = (uint)(param_1[uVar12] != 0);
        if (param_1[uVar12] != 0) break;
        uVar12 = uVar12 + 2;
      } while ((long)uVar12 < (long)(int)(param_3 & 0xfffffffe));
    }
    else {
      uVar7 = 0;
    }
    param_3 = (uint)uVar12 ^ 1;
    pbVar9 = param_1 + (param_4 & 1);
    uVar8 = 2;
  }
  param_1 = param_1 + (int)param_3;
  if (pbVar9 < param_1) {
    do {
      bVar3 = *pbVar9;
      if ((sqlite3CtypeMap[bVar3] & 1) == 0) {
        if (bVar3 == 0x2b) {
          pbVar9 = pbVar9 + uVar8;
        }
        else if (bVar3 == 0x2d) {
          bVar5 = false;
          pbVar9 = pbVar9 + uVar8;
          goto LAB_010634e8;
        }
        break;
      }
      pbVar9 = pbVar9 + uVar8;
    } while (pbVar9 < param_1);
  }
  bVar5 = true;
LAB_010634e8:
  pbVar10 = pbVar9;
  if (pbVar9 < param_1) {
    do {
      if (*pbVar10 != 0x30) break;
      pbVar10 = pbVar10 + uVar8;
    } while (pbVar10 < param_1);
  }
  if (pbVar10 < param_1) {
    uVar12 = 0;
    lVar13 = 0;
    do {
      pbVar1 = pbVar10 + uVar12;
      uVar4 = *pbVar1 - 0x30;
      bVar6 = uVar4 < 10;
      if (9 < uVar4) break;
      uVar12 = uVar12 + uVar8;
      lVar13 = (ulong)*pbVar1 + lVar13 * 10 + -0x30;
    } while (pbVar10 + uVar12 < param_1);
    if (lVar13 < 0) {
      lVar13 = 0x7fffffffffffffff;
      if (!bVar5) {
        lVar13 = -0x8000000000000000;
      }
      *param_2 = lVar13;
      iVar11 = (int)uVar12;
      goto joined_r0x01063590;
    }
  }
  else {
    uVar12 = 0;
    lVar13 = 0;
    bVar6 = true;
  }
  lVar2 = -lVar13;
  if (bVar5) {
    lVar2 = lVar13;
  }
  *param_2 = lVar2;
  iVar11 = (int)uVar12;
joined_r0x01063590:
  if ((iVar11 == 0) && (pbVar9 == pbVar10)) {
    uVar7 = 0xffffffff;
  }
  else if (uVar7 == 0 && !bVar6) {
    pbVar9 = pbVar10 + (uVar12 & 0xffffffff);
    do {
      if ((sqlite3CtypeMap[*pbVar9] & 1) == 0) {
        uVar7 = 1;
        goto LAB_010635e0;
      }
      pbVar9 = pbVar9 + uVar8;
    } while (pbVar9 < param_1);
    uVar7 = 0;
  }
LAB_010635e0:
  if (uVar8 * 0x13 <= (uint)uVar12) {
    if (uVar8 * 0x13 < (uint)uVar12) {
      lVar13 = 0x7fffffffffffffff;
      if (!bVar5) {
        lVar13 = -0x8000000000000000;
      }
      *param_2 = lVar13;
      return 2;
    }
    uVar12 = 0;
    pbVar9 = pbVar10;
    do {
      bVar3 = *pbVar9;
      pbVar1 = &DAT_01004f53 + uVar12;
      if ((uint)bVar3 != (uint)*pbVar1) break;
      bVar6 = uVar12 < 0x11;
      uVar12 = uVar12 + 1;
      pbVar9 = pbVar9 + uVar8;
    } while (bVar6);
    iVar11 = (uint)bVar3 - (uint)*pbVar1;
    if (iVar11 == 0) {
      iVar11 = pbVar10[(ulong)uVar8 * 0x12] - 0x38;
    }
    else {
      iVar11 = iVar11 * 10;
    }
    if (-1 < iVar11) {
      lVar13 = 0x7fffffffffffffff;
      if (!bVar5) {
        lVar13 = -0x8000000000000000;
      }
      uVar8 = 3;
      if (!bVar5) {
        uVar8 = uVar7;
      }
      *param_2 = lVar13;
      if (iVar11 != 0) {
        uVar8 = 2;
      }
      uVar7 = uVar8;
    }
  }
  return uVar7;
}

