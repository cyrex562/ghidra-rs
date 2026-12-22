
bool sqlite3_complete(byte *param_1)

{
  byte *pbVar1;
  char cVar2;
  uint uVar3;
  uint uVar4;
  byte bVar5;
  long lVar6;
  long lVar7;
  ulong uVar8;
  ulong uVar9;
  char *pcVar10;
  byte *pbVar11;
  byte *pbVar12;
  int iVar13;
  bool bVar14;
  
  uVar3 = (uint)*param_1;
  if (*param_1 == 0) {
    return false;
  }
  uVar9 = 0;
LAB_00448040:
  bVar5 = param_1[1];
  cVar2 = (char)uVar3;
  uVar4 = (uint)bVar5;
  if (';' < cVar2) {
    if (cVar2 == '[') {
      param_1 = param_1 + 1;
      if (bVar5 != 0x5d) {
        if (bVar5 == 0) {
          return false;
        }
        do {
          bVar5 = param_1[1];
          param_1 = param_1 + 1;
          if (bVar5 == 0) {
            return false;
          }
        } while (bVar5 != 0x5d);
      }
      if (bVar5 == 0) {
        return false;
      }
      lVar6 = 2;
      pbVar1 = param_1 + 1;
      uVar3 = (uint)param_1[1];
      goto LAB_00448099;
    }
    if (cVar2 != '`') goto switchD_0044806a_caseD_1;
switchD_0044806a_caseD_0:
    if (bVar5 == 0) {
      return false;
    }
    pbVar1 = param_1 + 1;
    uVar8 = (ulong)bVar5;
    while( true ) {
      pbVar1 = pbVar1 + 1;
      bVar5 = *pbVar1;
      if ((char)uVar8 == cVar2) break;
      uVar8 = (ulong)bVar5;
      if (bVar5 == 0) {
        return false;
      }
    }
LAB_00448092:
    uVar4 = (uint)bVar5;
    goto LAB_00448094;
  }
  if (cVar2 < '\"') {
    if ((0x17 < (byte)(uVar3 - 9)) || ((0x80001bUL >> ((ulong)(uVar3 - 9) & 0x3f) & 1) == 0))
    goto switchD_0044806a_caseD_1;
    pbVar1 = param_1 + 1;
    lVar6 = 1;
    uVar3 = uVar4;
    goto LAB_00448099;
  }
  switch(uVar3 - 0x22 & 0xff) {
  case 0:
  case 5:
    goto switchD_0044806a_caseD_0;
  default:
switchD_0044806a_caseD_1:
    if ((sqlite3CtypeMap[uVar3] & 0x46) == 0) goto LAB_0044808e;
    if ((sqlite3CtypeMap[bVar5] & 0x46) == 0) {
      pbVar1 = param_1 + 1;
      if (cVar2 == 'e') {
LAB_00448610:
        pbVar12 = param_1;
        goto LAB_004482da;
      }
      if (cVar2 < 'f') {
        if (cVar2 == 'E') goto LAB_00448610;
        if (cVar2 == 'T') goto LAB_0044850c;
      }
      else if (cVar2 == 't') {
LAB_0044850c:
        uVar4 = (uint)param_1[1];
      }
      goto LAB_00448094;
    }
    lVar6 = 2;
    do {
      lVar7 = lVar6;
      lVar6 = lVar7 + 1;
    } while ((sqlite3CtypeMap[param_1[lVar7]] & 0x46) != 0);
    pbVar1 = param_1 + lVar7;
    pbVar12 = param_1 + lVar7 + -1;
    if (0x31 < (byte)(cVar2 + 0xbdU)) {
LAB_004482da:
      uVar4 = (uint)pbVar12[1];
      goto LAB_00448094;
    }
    uVar8 = 1L << (cVar2 + 0xbdU & 0x3f);
    iVar13 = (int)lVar7;
    if ((uVar8 & 0x400000004) != 0) {
      if (iVar13 == 3) {
        iVar13 = 2;
        pbVar11 = &DAT_004b789d;
        do {
          if ((*param_1 == 0) || (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[*pbVar11])) {
            uVar4 = (uint)pbVar12[1];
            if (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[*pbVar11]) goto LAB_00448094;
            goto LAB_00448472;
          }
          param_1 = param_1 + 1;
          pbVar11 = pbVar11 + 1;
          bVar14 = iVar13 != 0;
          iVar13 = iVar13 + -1;
        } while (bVar14);
        uVar4 = (uint)pbVar12[1];
LAB_00448472:
        lVar6 = 7;
        uVar3 = uVar4;
      }
      else {
        if (iVar13 != 7) goto LAB_004482da;
        pbVar11 = param_1 + 7;
        pcVar10 = "explain";
        do {
          if ((*param_1 == 0) ||
             (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[(byte)*pcVar10])) {
            uVar4 = (uint)pbVar12[1];
            if (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[(byte)*pcVar10])
            goto LAB_00448094;
            lVar6 = 3;
            uVar3 = uVar4;
            goto LAB_00448099;
          }
          param_1 = param_1 + 1;
          pcVar10 = pcVar10 + 1;
        } while (param_1 != pbVar11);
        lVar6 = 3;
        uVar3 = (uint)pbVar12[1];
      }
      break;
    }
    if ((uVar8 & 0x2000000020000) == 0) {
      if (((uVar8 & 0x100000001) == 0) || (iVar13 != 6)) goto LAB_004482da;
      pbVar11 = param_1 + 6;
      pcVar10 = "create";
      do {
        if ((*param_1 == 0) ||
           (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[(byte)*pcVar10])) {
          uVar4 = (uint)pbVar12[1];
          if (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[(byte)*pcVar10])
          goto LAB_00448094;
          goto LAB_00448411;
        }
        param_1 = param_1 + 1;
        pcVar10 = pcVar10 + 1;
      } while (pbVar11 != param_1);
      uVar4 = (uint)pbVar12[1];
LAB_00448411:
      lVar6 = 4;
      uVar3 = uVar4;
      break;
    }
    if (iVar13 == 7) {
      pbVar11 = param_1 + 7;
      pcVar10 = "trigger";
      do {
        if ((*param_1 == 0) ||
           (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[(byte)*pcVar10])) {
          uVar4 = (uint)pbVar12[1];
          if (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[(byte)*pcVar10])
          goto LAB_00448094;
          goto LAB_004484d1;
        }
        param_1 = param_1 + 1;
        pcVar10 = pcVar10 + 1;
      } while (param_1 != pbVar11);
      uVar4 = (uint)pbVar12[1];
LAB_004484d1:
      lVar6 = 6;
      uVar3 = uVar4;
      break;
    }
    if (iVar13 == 4) {
      iVar13 = 3;
      pcVar10 = &DAT_004b788e;
      do {
        if ((*param_1 == 0) ||
           (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[(byte)*pcVar10]))
        goto LAB_00448518;
        param_1 = param_1 + 1;
        pcVar10 = pcVar10 + 1;
        bVar14 = iVar13 != 0;
        iVar13 = iVar13 + -1;
      } while (bVar14);
    }
    else {
      if (iVar13 != 9) {
        param_1 = pbVar12;
        goto LAB_0044850c;
      }
      pbVar11 = param_1 + 9;
      pcVar10 = "temporary";
      do {
        if ((*param_1 == 0) ||
           (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[(byte)*pcVar10]))
        goto LAB_00448518;
        param_1 = param_1 + 1;
        pcVar10 = pcVar10 + 1;
      } while (param_1 != pbVar11);
    }
    uVar4 = (uint)pbVar12[1];
    goto LAB_00448351;
  case 0xb:
    if (bVar5 != 0x2d) {
LAB_0044808e:
      pbVar1 = param_1 + 1;
      goto LAB_00448092;
    }
    while( true ) {
      if (*param_1 == 0) goto LAB_004480a5;
      if (*param_1 == 10) break;
      param_1 = param_1 + 1;
    }
    uVar3 = (uint)param_1[1];
    lVar6 = 1;
    pbVar1 = param_1 + 1;
    break;
  case 0xd:
    if (bVar5 != 0x2a) goto LAB_0044808e;
    bVar5 = param_1[2];
    if (bVar5 == 0) {
      return false;
    }
    param_1 = param_1 + 2;
    while ((bVar14 = bVar5 != 0x2a, bVar5 = param_1[1], bVar14 || (bVar5 != 0x2f))) {
      param_1 = param_1 + 1;
      if (bVar5 == 0) {
        return false;
      }
    }
    uVar3 = (uint)param_1[2];
    lVar6 = 1;
    pbVar1 = param_1 + 2;
    break;
  case 0x19:
    pbVar1 = param_1 + 1;
    lVar6 = 0;
    uVar3 = uVar4;
  }
  goto LAB_00448099;
LAB_00448518:
  uVar4 = (uint)pbVar12[1];
  if (sqlite3UpperToLower[*param_1] == sqlite3UpperToLower[(byte)*pcVar10]) {
LAB_00448351:
    lVar6 = 5;
    uVar3 = uVar4;
  }
  else {
LAB_00448094:
    lVar6 = 2;
    uVar3 = uVar4;
  }
LAB_00448099:
  uVar9 = (ulong)(byte)(&trans_13)[lVar6 + uVar9 * 8];
  param_1 = pbVar1;
  if ((char)uVar3 == '\0') {
LAB_004480a5:
    return (char)uVar9 == '\x01';
  }
  goto LAB_00448040;
}

