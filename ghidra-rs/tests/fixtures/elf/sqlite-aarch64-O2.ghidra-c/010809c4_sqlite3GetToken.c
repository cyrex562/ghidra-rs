
ulong sqlite3GetToken(byte *param_1,undefined4 *param_2)

{
  byte bVar1;
  long lVar2;
  bool bVar3;
  uint uVar4;
  int iVar5;
  ulong uVar6;
  byte bVar7;
  undefined4 uVar8;
  byte *pbVar9;
  ulong uVar10;
  int iVar11;
  long lVar12;
  ulong uVar13;
  byte *pbVar14;
  
  bVar7 = *param_1;
  lVar12 = 1;
  switch(aiClass[bVar7]) {
  case 0:
    if (param_1[1] == 0x27) {
      *param_2 = 0x99;
      uVar6 = 2;
      do {
        uVar10 = uVar6;
        uVar6 = uVar10 + 1;
      } while (((byte)sqlite3CtypeMap[param_1[uVar10]] >> 3 & 1) != 0);
      if ((param_1[uVar10] != 0x27) || ((uVar10 & 1) != 0)) {
        *param_2 = 0xb7;
        bVar7 = param_1[uVar10];
        while ((bVar7 != 0 && (bVar7 != 0x27))) {
          uVar10 = uVar10 + 1;
          bVar7 = param_1[uVar10];
        }
      }
      uVar4 = (uint)uVar10;
      if (param_1[(int)uVar4] != 0) {
        uVar4 = uVar4 + 1;
      }
      uVar6 = (ulong)uVar4;
      goto LAB_01080fbc;
    }
    goto LAB_01080bd4;
  case 1:
    uVar6 = 0;
    lVar12 = 0x100000000;
    do {
      lVar2 = uVar6 + 1;
      lVar12 = lVar12 + 0x100000000;
      uVar6 = uVar6 + 1;
    } while ((byte)aiClass[param_1[lVar2]] < 3);
    if ((sqlite3CtypeMap[param_1[lVar2]] & 0x46) == 0) {
      *param_2 = 0x3b;
      keywordCode(param_1,uVar6 & 0xffffffff);
      uVar6 = uVar6 & 0xffffffff;
      goto LAB_01080fbc;
    }
    lVar12 = lVar12 >> 0x20;
  case 2:
  case 0x1b:
    goto switchD_01080a04_caseD_2;
  case 3:
    goto switchD_01080a04_caseD_3;
  case 4:
  case 5:
    *param_2 = 0x9b;
    bVar7 = param_1[1];
    if (bVar7 == 0) {
      uVar10 = 1;
    }
    else {
      iVar5 = 0;
      uVar10 = 1;
      do {
        if ((sqlite3CtypeMap[bVar7] & 0x46) == 0) {
          iVar11 = (int)uVar10;
          if ((bVar7 == 0x28) && (0 < iVar5)) {
            param_1 = param_1 + iVar11;
            uVar6 = (ulong)(iVar11 + 1);
            goto LAB_01080ff4;
          }
          if ((bVar7 != 0x3a) || (uVar6 = (long)iVar11 + 1, param_1[uVar6] != 0x3a)) break;
        }
        else {
          iVar5 = iVar5 + 1;
          uVar6 = uVar10 & 0xffffffff;
        }
        uVar10 = (long)(int)uVar6 + 1;
        bVar7 = param_1[uVar10];
      } while (bVar7 != 0);
      uVar6 = uVar10 & 0xffffffff;
      if (iVar5 != 0) goto LAB_01080fbc;
    }
    *param_2 = 0xb7;
    uVar6 = uVar10 & 0xffffffff;
    goto LAB_01080fbc;
  case 6:
    uVar6 = 0;
    *param_2 = 0x9b;
    do {
      lVar12 = uVar6 + 1;
      uVar6 = uVar6 + 1;
    } while (0xfffffff5 < param_1[lVar12] - 0x3a);
    goto LAB_01080fbc;
  case 7:
    uVar6 = 0;
    do {
      lVar12 = uVar6 + 1;
      uVar6 = uVar6 + 1;
    } while ((sqlite3CtypeMap[param_1[lVar12]] & 1) != 0);
    goto LAB_01080d3c;
  case 8:
    bVar1 = param_1[1];
    if (bVar1 == 0) {
      uVar10 = 1;
    }
    else {
      uVar6 = 1;
      do {
        if ((bVar1 == bVar7) && (uVar6 = (long)(int)uVar6 + 1, param_1[uVar6] != bVar7)) {
          if (bVar7 != 0x27) goto LAB_01080c8c;
          uVar8 = 0x74;
          goto LAB_01080d40;
        }
        uVar10 = (long)(int)uVar6 + 1;
        bVar1 = param_1[uVar10];
        uVar6 = uVar10 & 0xffffffff;
      } while (bVar1 != 0);
    }
    *param_2 = 0xb7;
    uVar6 = uVar10 & 0xffffffff;
    goto LAB_01080fbc;
  case 9:
    if (bVar7 == 0x5d) {
      *param_2 = 0x3b;
      uVar6 = 1;
      goto LAB_01080fbc;
    }
    uVar6 = 1;
    do {
      pbVar9 = param_1 + uVar6;
      if (*pbVar9 == 0) {
        uVar8 = 0xb7;
        goto LAB_01080d40;
      }
      uVar6 = uVar6 + 1;
    } while (*pbVar9 != 0x5d);
    uVar8 = 0x3b;
    goto LAB_01080d40;
  case 10:
    if (param_1[1] != 0x7c) {
      uVar8 = 0x67;
      break;
    }
    uVar8 = 0x6f;
    goto LAB_01080fa4;
  case 0xb:
    if (param_1[1] != 0x2d) {
      uVar8 = 0x6b;
      break;
    }
    uVar6 = 2;
    bVar7 = param_1[2];
    while ((bVar7 != 0 && (bVar7 != 10))) {
      uVar6 = uVar6 + 1;
      bVar7 = param_1[uVar6];
    }
LAB_01080d3c:
    uVar8 = 0xb6;
    goto LAB_01080d40;
  case 0xc:
    bVar7 = param_1[1];
    if (bVar7 == 0x3c) {
      uVar8 = 0x68;
    }
    else {
      if (bVar7 == 0x3e) goto LAB_01080d88;
      if (bVar7 != 0x3d) {
        uVar8 = 0x38;
        break;
      }
      uVar8 = 0x37;
    }
    goto LAB_01080fa4;
  case 0xd:
    if (param_1[1] == 0x3e) {
      uVar8 = 0x69;
    }
    else {
      if (param_1[1] != 0x3d) {
        uVar8 = 0x36;
        break;
      }
      uVar8 = 0x39;
    }
    goto LAB_01080fa4;
  case 0xe:
    *param_2 = 0x35;
    uVar4 = 1;
    if (param_1[1] == 0x3d) {
      uVar4 = 2;
    }
    uVar6 = (ulong)uVar4;
    goto LAB_01080fbc;
  case 0xf:
    if (param_1[1] != 0x3d) goto switchD_01080a04_caseD_1c;
LAB_01080d88:
    uVar8 = 0x34;
LAB_01080fa4:
    *param_2 = uVar8;
    uVar6 = 2;
    goto LAB_01080fbc;
  case 0x10:
    if ((param_1[1] != 0x2a) || (param_1[2] == 0)) {
      uVar8 = 0x6d;
      break;
    }
    if ((param_1[2] == 0x2a) && (param_1[3] == 0x2f)) {
      uVar6 = 4;
      uVar8 = 0xb6;
    }
    else {
      uVar6 = 3;
      pbVar9 = param_1 + 4;
      bVar7 = param_1[3];
      do {
        if (bVar7 == 0) goto LAB_0108105c;
        pbVar14 = pbVar9 + 1;
        bVar1 = *pbVar9;
        bVar3 = bVar7 != 0x2a;
        iVar5 = (int)uVar6;
        uVar6 = (ulong)(iVar5 + 1);
        pbVar9 = pbVar14;
        bVar7 = bVar1;
      } while ((bVar3) || (bVar1 != 0x2f));
      uVar6 = (ulong)(iVar5 + 2);
LAB_0108105c:
      uVar8 = 0xb6;
    }
    goto LAB_01080d40;
  case 0x11:
    uVar8 = 0x16;
    break;
  case 0x12:
    uVar8 = 0x17;
    break;
  case 0x13:
    *param_2 = 1;
    uVar6 = 1;
    goto LAB_01080fbc;
  case 0x14:
    uVar8 = 0x6a;
    break;
  case 0x15:
    uVar8 = 0x6c;
    break;
  case 0x16:
    uVar8 = 0x6e;
    break;
  case 0x17:
    uVar8 = 0x19;
    break;
  case 0x18:
    uVar8 = 0x66;
    break;
  case 0x19:
    uVar8 = 0x71;
    break;
  case 0x1a:
    if (param_1[1] - 0x3a < 0xfffffff6) {
      uVar8 = 0x8c;
      break;
    }
    goto switchD_01080a04_caseD_3;
  default:
switchD_01080a04_caseD_1c:
    uVar8 = 0xb7;
    break;
  case 0x1d:
    uVar6 = 0;
    uVar8 = 0xb7;
    goto LAB_01080d40;
  case 0x1e:
    if ((param_1[1] == 0xbb) && (param_1[2] == 0xbf)) {
      *param_2 = 0xb6;
      uVar6 = 3;
      goto LAB_01080fbc;
    }
LAB_01080bd4:
    lVar12 = 1;
    goto switchD_01080a04_caseD_2;
  }
  *param_2 = uVar8;
  uVar6 = 1;
LAB_01080fbc:
  return uVar6 & 0xffffffff;
  while( true ) {
    uVar6 = (ulong)((int)uVar10 + 1);
    if ((bVar7 == 0x29) || ((sqlite3CtypeMap[(uint)bVar7] & 1) != 0)) break;
LAB_01080ff4:
    uVar10 = uVar6;
    param_1 = param_1 + 1;
    bVar7 = *param_1;
    if (bVar7 == 0) goto LAB_0108101c;
  }
  if (bVar7 != 0x29) {
LAB_0108101c:
    *param_2 = 0xb7;
    uVar6 = uVar10;
  }
  goto LAB_01080fbc;
switchD_01080a04_caseD_3:
  *param_2 = 0x9a;
  if (((*param_1 == 0x30) && ((param_1[1] | 0x20) == 0x78)) &&
     (((byte)sqlite3CtypeMap[param_1[2]] >> 3 & 1) != 0)) {
    uVar6 = 2;
    pbVar9 = param_1 + 3;
    do {
      bVar7 = *pbVar9;
      uVar6 = (ulong)((int)uVar6 + 1);
      pbVar9 = pbVar9 + 1;
    } while (((byte)sqlite3CtypeMap[bVar7] >> 3 & 1) != 0);
  }
  else {
    lVar12 = 0;
    do {
      pbVar9 = param_1 + lVar12;
      lVar12 = lVar12 + 1;
    } while (0xfffffff5 < *pbVar9 - 0x3a);
    if (*pbVar9 == 0x2e) {
      do {
        pbVar9 = param_1 + lVar12;
        lVar12 = lVar12 + 1;
      } while (0xfffffff5 < *pbVar9 - 0x3a);
      *param_2 = 0x98;
    }
    uVar6 = lVar12 - 1;
    uVar10 = (ulong)(int)uVar6;
    pbVar9 = param_1 + uVar10;
    uVar13 = (ulong)*pbVar9;
    if ((*pbVar9 | 0x20) == 0x65) {
      bVar7 = pbVar9[1];
      if ((0xfffffff5 < bVar7 - 0x3a) ||
         (((bVar7 == 0x2d || (bVar7 == 0x2b)) && (0xfffffff5 < pbVar9[2] - 0x3a)))) {
        lVar12 = (uVar6 << 0x20) + 0x100000000;
        uVar10 = (long)((uVar6 << 0x20) + 0x200000000) >> 0x20;
        do {
          uVar6 = uVar10;
          lVar12 = lVar12 + 0x100000000;
          uVar10 = uVar6 + 1;
        } while (0xfffffff5 < param_1[uVar6] - 0x3a);
        uVar10 = lVar12 >> 0x20;
        *param_2 = 0x98;
        uVar13 = (ulong)param_1[uVar10];
      }
    }
    if ((sqlite3CtypeMap[uVar13] & 0x46) != 0) {
      param_1 = param_1 + uVar10;
      uVar6 = uVar10 & 0xffffffff;
      do {
        param_1 = param_1 + 1;
        *param_2 = 0xb7;
        uVar6 = (ulong)((int)uVar6 + 1);
      } while ((sqlite3CtypeMap[*param_1] & 0x46) != 0);
    }
  }
  goto LAB_01080fbc;
switchD_01080a04_caseD_2:
  uVar6 = (ulong)((int)lVar12 - 1);
  pbVar9 = param_1 + lVar12;
  do {
    bVar7 = *pbVar9;
    uVar6 = (ulong)((int)uVar6 + 1);
    pbVar9 = pbVar9 + 1;
  } while ((sqlite3CtypeMap[bVar7] & 0x46) != 0);
LAB_01080c8c:
  uVar8 = 0x3b;
LAB_01080d40:
  *param_2 = uVar8;
  goto LAB_01080fbc;
}

