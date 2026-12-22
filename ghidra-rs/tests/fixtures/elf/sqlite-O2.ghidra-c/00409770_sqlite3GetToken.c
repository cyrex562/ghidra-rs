
ulong sqlite3GetToken(byte *param_1,undefined4 *param_2)

{
  long lVar1;
  byte bVar2;
  byte *pbVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  ulong uVar7;
  ulong uVar8;
  long lVar9;
  ulong uVar10;
  undefined4 uVar11;
  byte bVar12;
  byte *pbVar13;
  
  bVar12 = *param_1;
  switch(aiClass[bVar12]) {
  case 0:
    if (param_1[1] == 0x27) {
      *param_2 = 0x99;
      if ((sqlite3CtypeMap[param_1[2]] & 8) == 0) {
        if (param_1[2] == 0x27) {
          uVar7 = 2;
          goto LAB_00409dfc;
        }
        pbVar13 = param_1 + 2;
        uVar7 = 2;
      }
      else {
        pbVar3 = param_1 + 3;
        do {
          pbVar13 = pbVar3;
          pbVar3 = pbVar13 + 1;
        } while ((sqlite3CtypeMap[*pbVar13] & 8) != 0);
        uVar5 = (int)pbVar13 - (int)param_1;
        uVar7 = (ulong)uVar5;
        if ((*pbVar13 == 0x27) && ((uVar5 & 1) == 0)) goto LAB_00409dfc;
      }
      *param_2 = 0xb7;
      bVar12 = *pbVar13;
      if (bVar12 != 0x27) {
        if (bVar12 == 0) {
          return uVar7;
        }
        iVar6 = (int)uVar7;
        uVar10 = (ulong)(iVar6 + 1);
        uVar8 = uVar10;
        do {
          uVar7 = uVar8;
          bVar12 = param_1[uVar7 + ((long)iVar6 - uVar10) + 1];
          if (bVar12 == 0) break;
          uVar8 = uVar7 + 1;
        } while (bVar12 != 0x27);
      }
      if (bVar12 == 0) {
        return uVar7;
      }
LAB_00409dfc:
      return (ulong)((int)uVar7 + 1);
    }
  case 2:
  case 0x1b:
switchD_0040979a_caseD_2:
    lVar9 = 1;
    uVar7 = 1;
LAB_004097b1:
    if ((sqlite3CtypeMap[param_1[lVar9]] & 0x46) != 0) {
      iVar6 = (int)uVar7;
      uVar10 = (ulong)(iVar6 + 1);
      uVar8 = uVar10;
      do {
        uVar7 = uVar8;
        uVar8 = uVar7 + 1;
      } while ((sqlite3CtypeMap[param_1[uVar7 + 1 + ((long)iVar6 - uVar10)]] & 0x46) != 0);
    }
    *param_2 = 0x3b;
    return uVar7;
  case 1:
    pbVar13 = param_1 + 2;
    uVar5 = 1;
    if ((byte)aiClass[param_1[1]] < 3) {
      do {
        uVar4 = uVar5;
        bVar12 = *pbVar13;
        pbVar13 = pbVar13 + 1;
        uVar5 = uVar4 + 1;
      } while ((byte)aiClass[bVar12] < 3);
      if ((sqlite3CtypeMap[bVar12] & 0x46) == 0) {
        *param_2 = 0x3b;
        keywordCode_part_0_constprop_0(param_1,uVar5,param_2);
        return (ulong)uVar5;
      }
      uVar4 = uVar4 + 2;
      uVar7 = (ulong)uVar4;
      lVar9 = (long)(int)uVar4;
    }
    else {
      if ((sqlite3CtypeMap[param_1[1]] & 0x46) == 0) {
        *param_2 = 0x3b;
        return 1;
      }
      lVar9 = 2;
      uVar7 = 2;
    }
    goto LAB_004097b1;
  case 3:
    goto LAB_00409a45;
  case 4:
  case 5:
    *param_2 = 0x9b;
    bVar12 = param_1[1];
    if (bVar12 == 0) {
      uVar7 = 1;
    }
    else {
      iVar6 = 0;
      uVar7 = 1;
      lVar9 = 1;
      do {
        uVar5 = (uint)bVar12;
        if ((sqlite3CtypeMap[(int)uVar5] & 0x46) == 0) {
          if ((uVar5 == 0x28) && (iVar6 != 0)) {
            param_1 = param_1 + (long)(int)uVar7 + 1;
            goto LAB_00409e2a;
          }
          if ((uVar5 != 0x3a) || (param_1[lVar9 + 1] != 0x3a)) break;
          uVar7 = (ulong)((int)uVar7 + 1);
        }
        else {
          iVar6 = iVar6 + 1;
        }
        uVar5 = (int)uVar7 + 1;
        uVar7 = (ulong)uVar5;
        lVar9 = (long)(int)uVar5;
        bVar12 = param_1[lVar9];
      } while (bVar12 != 0);
      if (iVar6 != 0) {
        return uVar7;
      }
    }
    goto LAB_00409e37;
  case 6:
    *param_2 = 0x9b;
    if ((sqlite3CtypeMap[param_1[1]] & 4) != 0) {
      uVar7 = 2;
      do {
        pbVar13 = param_1 + uVar7;
        uVar8 = uVar7;
        uVar7 = uVar7 + 1;
      } while ((sqlite3CtypeMap[*pbVar13] & 4) != 0);
      return uVar8;
    }
    break;
  case 7:
    uVar7 = 2;
    if ((sqlite3CtypeMap[param_1[1]] & 1) == 0) {
      uVar8 = 1;
    }
    else {
      do {
        uVar8 = uVar7;
        uVar7 = uVar8 + 1;
      } while ((sqlite3CtypeMap[param_1[uVar8]] & 1) != 0);
    }
LAB_00409ca0:
    *param_2 = 0xb6;
    return uVar8;
  case 8:
    uVar7 = 1;
    lVar9 = 1;
    bVar2 = param_1[1];
    while (bVar2 != 0) {
      iVar6 = (int)uVar7;
      if (bVar12 == bVar2) {
        if (bVar12 != param_1[lVar9 + 1]) {
          if (bVar12 == 0x27) {
            *param_2 = 0x74;
            return (ulong)(iVar6 + 1);
          }
          *param_2 = 0x3b;
          return (ulong)(iVar6 + 1);
        }
        iVar6 = iVar6 + 1;
      }
      uVar7 = (ulong)(iVar6 + 1U);
      lVar9 = (long)(int)(iVar6 + 1U);
      bVar2 = param_1[lVar9];
    }
LAB_00409e37:
    *param_2 = 0xb7;
    return uVar7;
  case 9:
    if (bVar12 == 0x5d) {
      uVar7 = 1;
      uVar11 = 0x3b;
    }
    else {
      uVar7 = 1;
      do {
        param_1 = param_1 + 1;
        if (*param_1 == 0) {
          uVar11 = 0xb7;
          goto LAB_00409bdc;
        }
        uVar7 = (ulong)((int)uVar7 + 1);
      } while (*param_1 != 0x5d);
      uVar11 = 0x3b;
    }
LAB_00409bdc:
    *param_2 = uVar11;
    return uVar7;
  case 10:
    if (param_1[1] == 0x7c) {
      *param_2 = 0x6f;
      return 2;
    }
    *param_2 = 0x67;
    break;
  case 0xb:
    if (param_1[1] == 0x2d) {
      if ((param_1[2] == 10) || (param_1[2] == 0)) {
        uVar8 = 2;
      }
      else {
        uVar7 = 3;
        do {
          uVar8 = uVar7;
          if (param_1[uVar8] == 0) break;
          uVar7 = uVar8 + 1;
        } while (param_1[uVar8] != 10);
      }
      goto LAB_00409ca0;
    }
    *param_2 = 0x6b;
    break;
  case 0xc:
    bVar12 = param_1[1];
    if (bVar12 == 0x3d) {
      *param_2 = 0x37;
      return 2;
    }
    if (bVar12 != 0x3e) {
      if (bVar12 == 0x3c) {
        *param_2 = 0x68;
        return 2;
      }
      *param_2 = 0x38;
      return 1;
    }
LAB_00409cba:
    *param_2 = 0x34;
    return 2;
  case 0xd:
    if (param_1[1] == 0x3d) {
      *param_2 = 0x39;
      return 2;
    }
    if (param_1[1] == 0x3e) {
      *param_2 = 0x69;
      return 2;
    }
    *param_2 = 0x36;
    return 1;
  case 0xe:
    *param_2 = 0x35;
    if (param_1[1] == 0x3d) {
      return 2;
    }
    break;
  case 0xf:
    if (param_1[1] == 0x3d) goto LAB_00409cba;
  default:
    *param_2 = 0xb7;
    break;
  case 0x10:
    if (param_1[1] == 0x2a) {
      uVar7 = 3;
      bVar12 = param_1[2];
      if (param_1[2] != 0) {
        do {
          bVar2 = param_1[uVar7];
          uVar8 = uVar7 & 0xffffffff;
          if ((bVar12 == 0x2a) && (bVar2 == 0x2f)) {
            uVar8 = (ulong)((int)uVar7 + 1);
            break;
          }
          uVar7 = uVar7 + 1;
          bVar12 = bVar2;
        } while (bVar2 != 0);
        goto LAB_00409ca0;
      }
    }
    *param_2 = 0x6d;
    break;
  case 0x11:
    *param_2 = 0x16;
    break;
  case 0x12:
    *param_2 = 0x17;
    break;
  case 0x13:
    *param_2 = 1;
    break;
  case 0x14:
    *param_2 = 0x6a;
    break;
  case 0x15:
    *param_2 = 0x6c;
    break;
  case 0x16:
    *param_2 = 0x6e;
    break;
  case 0x17:
    *param_2 = 0x19;
    break;
  case 0x18:
    *param_2 = 0x66;
    break;
  case 0x19:
    *param_2 = 0x71;
    break;
  case 0x1a:
    if ((sqlite3CtypeMap[param_1[1]] & 4) == 0) {
      *param_2 = 0x8c;
      return 1;
    }
LAB_00409a45:
    *param_2 = 0x9a;
    bVar12 = *param_1;
    if (bVar12 == 0x30) {
      if ((param_1[1] & 0xdf) == 0x58) {
        uVar7 = 1;
        if ((sqlite3CtypeMap[param_1[2]] & 8) != 0) {
          if ((sqlite3CtypeMap[param_1[3]] & 8) == 0) {
            return 3;
          }
          uVar7 = 4;
          do {
            pbVar13 = param_1 + uVar7;
            uVar8 = uVar7;
            uVar7 = uVar7 + 1;
          } while ((sqlite3CtypeMap[*pbVar13] & 8) != 0);
          return uVar8;
        }
      }
      else {
        uVar7 = 1;
      }
LAB_00409a80:
      do {
        uVar8 = uVar7;
        bVar12 = param_1[uVar8];
        uVar7 = uVar8 + 1;
      } while ((sqlite3CtypeMap[bVar12] & 4) != 0);
    }
    else {
      uVar7 = 1;
      if ((sqlite3CtypeMap[bVar12] & 4) != 0) goto LAB_00409a80;
      uVar8 = 0;
    }
    iVar6 = (int)uVar8;
    if (bVar12 == 0x2e) {
      uVar5 = iVar6 + 1;
      lVar9 = (long)(int)uVar5;
      pbVar13 = param_1 + lVar9;
      if ((sqlite3CtypeMap[*pbVar13] & 4) != 0) {
        lVar1 = (long)iVar6 + 2;
        do {
          lVar9 = lVar1;
          lVar1 = lVar9 + 1;
        } while ((sqlite3CtypeMap[param_1[lVar9]] & 4) != 0);
        pbVar13 = param_1 + lVar9;
        uVar5 = ((iVar6 + 2) - (int)((long)iVar6 + 2)) + (int)lVar9;
      }
      uVar8 = (ulong)uVar5;
      *param_2 = 0x98;
    }
    else {
      lVar9 = (long)iVar6;
      pbVar13 = param_1 + lVar9;
    }
    uVar7 = (ulong)*pbVar13;
    if ((*pbVar13 & 0xdf) != 0x45) goto LAB_00409b24;
    iVar6 = (int)uVar8;
    if ((sqlite3CtypeMap[param_1[lVar9 + 1]] & 4) == 0) {
      if (((param_1[lVar9 + 1] - 0x2b & 0xfd) != 0) ||
         ((sqlite3CtypeMap[param_1[lVar9 + 2]] & 4) == 0)) goto LAB_00409b24;
      lVar9 = (long)(iVar6 + 2);
LAB_00409ae0:
      pbVar3 = param_1 + lVar9 + 1;
      do {
        pbVar13 = pbVar3;
        pbVar3 = pbVar13 + 1;
      } while ((sqlite3CtypeMap[*pbVar13] & 4) != 0);
      uVar5 = ((iVar6 + 3) - (int)(param_1 + lVar9 + 1)) + (int)pbVar13;
    }
    else {
      uVar5 = iVar6 + 2;
      lVar9 = (long)(int)uVar5;
      pbVar13 = param_1 + lVar9;
      if ((sqlite3CtypeMap[*pbVar13] & 4) != 0) goto LAB_00409ae0;
    }
    uVar8 = (ulong)uVar5;
    *param_2 = 0x98;
    uVar7 = (ulong)*pbVar13;
LAB_00409b24:
    if ((sqlite3CtypeMap[uVar7] & 0x46) == 0) {
      return uVar8;
    }
    uVar7 = (ulong)((int)uVar8 + 1);
    lVar9 = (long)(int)uVar8 - uVar7;
    do {
      *param_2 = 0xb7;
      lVar1 = uVar7 + 1;
      uVar8 = uVar7;
      uVar7 = uVar7 + 1;
    } while ((sqlite3CtypeMap[param_1[lVar1 + lVar9]] & 0x46) != 0);
    return uVar8;
  case 0x1d:
    *param_2 = 0xb7;
    return 0;
  case 0x1e:
    if ((param_1[1] == 0xbb) && (param_1[2] == 0xbf)) {
      *param_2 = 0xb6;
      return 3;
    }
    goto switchD_0040979a_caseD_2;
  }
  return 1;
LAB_00409e2a:
  uVar5 = (uint)*param_1;
  iVar6 = (int)uVar7;
  uVar7 = (ulong)(iVar6 + 1);
  if (uVar5 == 0) goto LAB_00409e37;
  if ((sqlite3CtypeMap[(int)uVar5] & 1) != 0) {
    if (uVar5 != 0x29) goto LAB_00409e37;
    goto LAB_0040a06b;
  }
  param_1 = param_1 + 1;
  if (uVar5 == 0x29) {
LAB_0040a06b:
    return (ulong)(iVar6 + 2);
  }
  goto LAB_00409e2a;
}

