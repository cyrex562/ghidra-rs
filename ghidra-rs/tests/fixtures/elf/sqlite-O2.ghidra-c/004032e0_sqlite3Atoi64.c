
uint sqlite3Atoi64(byte *param_1,ulong *param_2,uint param_3,uint param_4)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  byte *pbVar5;
  byte *pbVar6;
  uint uVar7;
  byte *pbVar8;
  ulong uVar9;
  int iVar10;
  int iVar11;
  bool bVar12;
  
  if ((char)param_4 == '\x01') {
    uVar7 = 0;
    iVar4 = 1;
    pbVar8 = param_1;
  }
  else {
    param_3 = param_3 & 0xfffffffe;
    uVar3 = 3 - (param_4 & 0xff);
    if ((int)uVar3 < (int)param_3) {
      pbVar8 = param_1 + (int)uVar3;
      do {
        if (*pbVar8 != 0) break;
        uVar3 = uVar3 + 2;
        pbVar8 = pbVar8 + 2;
      } while ((int)uVar3 < (int)param_3);
    }
    iVar4 = 2;
    uVar7 = (uint)((int)uVar3 < (int)param_3);
    param_3 = uVar3 ^ 1;
    pbVar8 = param_1 + (param_4 & 1);
  }
  param_1 = param_1 + (int)param_3;
  if (pbVar8 < param_1) {
    do {
      if ((sqlite3CtypeMap[*pbVar8] & 1) == 0) {
        if (param_1 <= pbVar8) break;
        if (*pbVar8 == 0x2d) {
          pbVar8 = pbVar8 + iVar4;
          if (param_1 <= pbVar8) break;
          iVar10 = 1;
        }
        else {
          iVar10 = 0;
          if ((*pbVar8 == 0x2b) && (pbVar8 = pbVar8 + iVar4, param_1 <= pbVar8)) break;
        }
        pbVar6 = pbVar8;
        goto LAB_004033ac;
      }
      pbVar8 = pbVar8 + iVar4;
    } while (pbVar8 < param_1);
  }
  *param_2 = 0;
  return 0xffffffff;
  while (pbVar6 = pbVar6 + iVar4, pbVar6 < param_1) {
LAB_004033ac:
    if (*pbVar6 != 0x30) {
      bVar12 = pbVar8 == pbVar6;
      pbVar5 = pbVar6;
      if (pbVar6 < param_1) {
        iVar11 = 0;
        uVar9 = 0;
        goto LAB_00403414;
      }
      if (iVar10 == 0) {
        iVar11 = 0;
        *param_2 = 0;
        if (pbVar8 == pbVar6) {
          return 0xffffffff;
        }
        goto LAB_00403465;
      }
      uVar9 = 0;
      iVar11 = 0;
      goto LAB_0040343a;
    }
  }
  bVar12 = pbVar6 == pbVar8;
  iVar11 = 0;
  uVar9 = 0;
  pbVar5 = pbVar6;
  goto LAB_00403435;
  while( true ) {
    pbVar5 = pbVar5 + iVar4;
    iVar11 = iVar11 + iVar4;
    uVar9 = (long)(char)bVar1 + -0x30 + uVar9 * 10;
    if (param_1 <= pbVar5) break;
LAB_00403414:
    bVar1 = *pbVar5;
    if (9 < (int)(char)bVar1 - 0x30U) break;
  }
  bVar12 = bVar12 && iVar11 == 0;
  if ((long)uVar9 < 0) {
    uVar9 = -(long)iVar10 ^ 0x7fffffffffffffff;
    goto LAB_0040343d;
  }
LAB_00403435:
  if (iVar10 != 0) {
LAB_0040343a:
    uVar9 = -uVar9;
  }
LAB_0040343d:
  *param_2 = uVar9;
  if (bVar12) {
    return 0xffffffff;
  }
  if ((uVar7 == 0) && (pbVar5 < param_1)) {
    pbVar8 = pbVar6 + iVar11;
    do {
      if ((sqlite3CtypeMap[*pbVar8] & 1) == 0) {
        uVar7 = 1;
        break;
      }
      pbVar8 = pbVar8 + iVar4;
    } while (pbVar8 < param_1);
  }
LAB_00403465:
  if (iVar11 < iVar4 * 0x13) {
    return uVar7;
  }
  if (iVar4 * 0x13 == iVar11) {
    pbVar5 = &DAT_004b7042;
    pbVar8 = pbVar6;
    do {
      iVar11 = (int)pbVar5;
      bVar1 = *pbVar8;
      bVar2 = *pbVar5;
      pbVar8 = pbVar8 + iVar4;
      pbVar5 = pbVar5 + 1;
    } while (iVar11 != 0x4b7053 && bVar1 == bVar2);
    if (bVar1 == bVar2) {
      iVar4 = (int)(char)pbVar6[iVar4 * 0x12];
      if (iVar4 + -0x38 < 0) {
        return uVar7;
      }
      if (iVar10 == 0) {
        *param_2 = 0x7fffffffffffffff;
        if (iVar4 == 0x38) {
          return 3;
        }
        return 2;
      }
      *param_2 = 0x8000000000000000;
      if (iVar4 == 0x38) {
        return uVar7;
      }
      return 2;
    }
    if ((char)bVar1 < (char)bVar2) {
      return uVar7;
    }
  }
  if (iVar10 == 0) {
    *param_2 = 0x7fffffffffffffff;
  }
  else {
    *param_2 = 0x8000000000000000;
  }
  return 2;
}

