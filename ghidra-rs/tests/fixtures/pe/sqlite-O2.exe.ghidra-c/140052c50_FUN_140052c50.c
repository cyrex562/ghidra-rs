
ulonglong FUN_140052c50(byte *param_1,uint *param_2)

{
  bool bVar1;
  longlong lVar2;
  int iVar3;
  ulonglong uVar4;
  byte *pbVar5;
  ulonglong uVar6;
  byte bVar7;
  int iVar8;
  longlong lVar9;
  byte bVar10;
  ulonglong uVar11;
  
  bVar10 = *param_1;
  lVar9 = 1;
  switch((&DAT_1400fff90)[bVar10]) {
  case 0:
    if (param_1[1] == 0x27) {
      *param_2 = 0x99;
      uVar4 = 1;
      do {
        lVar9 = uVar4 + 1;
        uVar4 = uVar4 + 1;
      } while (((&DAT_1400fd560)[param_1[lVar9]] & 8) != 0);
      if ((uVar4 & 1) != 0 || param_1[lVar9] != 0x27) {
        *param_2 = 0xb7;
        for (; (param_1[uVar4] != 0 && (param_1[uVar4] != 0x27)); uVar4 = uVar4 + 1) {
        }
      }
      return (ulonglong)(((int)uVar4 + 1) - (uint)(param_1[(int)uVar4] == 0));
    }
  case 2:
  case 0x1b:
switchD_140052c8c_caseD_2:
    uVar4 = (ulonglong)((int)lVar9 - 1);
    pbVar5 = param_1 + lVar9;
    do {
      bVar10 = *pbVar5;
      uVar4 = (ulonglong)((int)uVar4 + 1);
      pbVar5 = pbVar5 + 1;
    } while (((&DAT_1400fd560)[bVar10] & 0x46) != 0);
LAB_140052f62:
    *param_2 = 0x3b;
    break;
  case 1:
    uVar4 = 0;
    lVar9 = 0x100000000;
    do {
      lVar2 = uVar4 + 1;
      lVar9 = lVar9 + 0x100000000;
      uVar4 = uVar4 + 1;
    } while ((byte)(&DAT_1400fff90)[param_1[lVar2]] < 3);
    if (((&DAT_1400fd560)[param_1[lVar2]] & 0x46) == 0) {
      *param_2 = 0x3b;
      FUN_1400533b0(param_1,(uint)uVar4,param_2);
      return uVar4;
    }
    lVar9 = lVar9 >> 0x20;
    goto switchD_140052c8c_caseD_2;
  case 3:
    goto switchD_140052c8c_caseD_3;
  case 4:
  case 5:
    *param_2 = 0x9b;
    bVar10 = param_1[1];
    uVar4 = 1;
    if (bVar10 != 0) {
      iVar8 = 0;
      do {
        if (((&DAT_1400fd560)[bVar10] & 0x46) == 0) {
          iVar3 = (int)uVar4;
          if (0 < iVar8 && bVar10 == 0x28) {
            pbVar5 = param_1 + iVar3;
            uVar4 = (ulonglong)(iVar3 + 1);
            goto LAB_140053362;
          }
          if ((bVar10 != 0x3a) || (param_1[(longlong)iVar3 + 1] != 0x3a)) break;
          uVar4 = (longlong)iVar3 + 1U & 0xffffffff;
        }
        else {
          iVar8 = iVar8 + 1;
        }
        bVar10 = param_1[(longlong)(int)uVar4 + 1];
        uVar4 = (longlong)(int)uVar4 + 1;
      } while (bVar10 != 0);
      if (iVar8 != 0) {
        return uVar4;
      }
    }
    goto LAB_140052d1d;
  case 6:
    *param_2 = 0x9b;
    uVar4 = 0;
    do {
      lVar9 = uVar4 + 1;
      uVar4 = uVar4 + 1;
    } while (0xf5 < (byte)(param_1[lVar9] - 0x3a));
    break;
  case 7:
    uVar4 = 0;
    do {
      lVar9 = uVar4 + 1;
      uVar4 = uVar4 + 1;
    } while (((&DAT_1400fd560)[param_1[lVar9]] & 1) != 0);
    goto LAB_140053021;
  case 8:
    uVar4 = 1;
    bVar7 = param_1[1];
    while (bVar7 != 0) {
      if ((bVar7 == bVar10) &&
         (iVar8 = (int)uVar4, uVar4 = (longlong)iVar8 + 1, param_1[(longlong)iVar8 + 1] != bVar10))
      {
        if (bVar10 == 0x27) {
          *param_2 = 0x74;
          return uVar4;
        }
        goto LAB_140052f62;
      }
      iVar8 = (int)uVar4;
      uVar4 = (longlong)iVar8 + 1;
      bVar7 = param_1[(longlong)iVar8 + 1];
    }
LAB_140052d1d:
    *param_2 = 0xb7;
    break;
  case 9:
    if (bVar10 == 0x5d) {
      uVar4 = 1;
      *param_2 = 0x3b;
    }
    else {
      uVar4 = 1;
      do {
        pbVar5 = param_1 + uVar4;
        if (*pbVar5 == 0) {
          *param_2 = 0xb7;
          return uVar4;
        }
        uVar4 = uVar4 + 1;
      } while (*pbVar5 != 0x5d);
      *param_2 = 0x3b;
    }
    break;
  case 10:
    if (param_1[1] == 0x7c) {
      *param_2 = 0x6f;
      uVar4 = 2;
    }
    else {
      *param_2 = 0x67;
      uVar4 = 1;
    }
    break;
  case 0xb:
    if (param_1[1] != 0x2d) {
      *param_2 = 0x6b;
      return 1;
    }
    for (uVar4 = 2; (param_1[uVar4] != 0 && (param_1[uVar4] != 10)); uVar4 = uVar4 + 1) {
    }
    goto LAB_140053021;
  case 0xc:
    bVar10 = param_1[1];
    if (bVar10 == 0x3c) {
      *param_2 = 0x68;
      return 2;
    }
    if (bVar10 != 0x3e) {
      if (bVar10 == 0x3d) {
        *param_2 = 0x37;
        return 2;
      }
      *param_2 = 0x38;
      return 1;
    }
    goto LAB_14005308f;
  case 0xd:
    if (param_1[1] == 0x3e) {
      *param_2 = 0x69;
      uVar4 = 2;
    }
    else if (param_1[1] == 0x3d) {
      *param_2 = 0x39;
      uVar4 = 2;
    }
    else {
      *param_2 = 0x36;
      uVar4 = 1;
    }
    break;
  case 0xe:
    *param_2 = 0x35;
    uVar4 = (ulonglong)((param_1[1] == 0x3d) + 1);
    break;
  case 0xf:
    if (param_1[1] != 0x3d) goto switchD_140052c8c_caseD_1c;
LAB_14005308f:
    *param_2 = 0x34;
    uVar4 = 2;
    break;
  case 0x10:
    if ((param_1[1] != 0x2a) || (param_1[2] == 0)) {
      *param_2 = 0x6d;
      return 1;
    }
    uVar4 = 4;
    if (param_1[3] != 0x2f || param_1[2] != 0x2a) {
      lVar9 = 0;
      bVar10 = param_1[3];
      do {
        if (bVar10 == 0) {
          uVar4 = (ulonglong)((int)lVar9 + 3);
          goto LAB_140053021;
        }
        lVar2 = lVar9 + 4;
        lVar9 = lVar9 + 1;
        bVar1 = bVar10 != 0x2a;
        bVar10 = param_1[lVar2];
      } while (param_1[lVar2] != 0x2f || bVar1);
      uVar4 = (ulonglong)((int)lVar9 + 4);
    }
LAB_140053021:
    *param_2 = 0xb6;
    break;
  case 0x11:
    *param_2 = 0x16;
    uVar4 = 1;
    break;
  case 0x12:
    *param_2 = 0x17;
    uVar4 = 1;
    break;
  case 0x13:
    *param_2 = 1;
    uVar4 = 1;
    break;
  case 0x14:
    *param_2 = 0x6a;
    uVar4 = 1;
    break;
  case 0x15:
    *param_2 = 0x6c;
    uVar4 = 1;
    break;
  case 0x16:
    *param_2 = 0x6e;
    uVar4 = 1;
    break;
  case 0x17:
    *param_2 = 0x19;
    uVar4 = 1;
    break;
  case 0x18:
    *param_2 = 0x66;
    uVar4 = 1;
    break;
  case 0x19:
    *param_2 = 0x71;
    uVar4 = 1;
    break;
  case 0x1a:
    if ((byte)(param_1[1] - 0x3a) < 0xf6) {
      *param_2 = 0x8c;
      return 1;
    }
    goto switchD_140052c8c_caseD_3;
  default:
switchD_140052c8c_caseD_1c:
    *param_2 = 0xb7;
    uVar4 = 1;
    break;
  case 0x1d:
    *param_2 = 0xb7;
    uVar4 = 0;
    break;
  case 0x1e:
    if ((param_1[1] == 0xbb) && (param_1[2] == 0xbf)) {
      *param_2 = 0xb6;
      return 3;
    }
    goto switchD_140052c8c_caseD_2;
  }
  return uVar4;
switchD_140052c8c_caseD_3:
  *param_2 = 0x9a;
  if (((*param_1 == 0x30) && ((param_1[1] | 0x20) == 0x78)) &&
     (((&DAT_1400fd560)[param_1[2]] & 8) != 0)) {
    lVar9 = 3;
    do {
      pbVar5 = param_1 + lVar9;
      lVar9 = lVar9 + 1;
    } while (((&DAT_1400fd560)[*pbVar5] & 8) != 0);
    return (ulonglong)((int)lVar9 - 1);
  }
  uVar4 = 0xffffffffffffffff;
  do {
    lVar9 = uVar4 + 1;
    uVar4 = uVar4 + 1;
  } while (0xf5 < (byte)(param_1[lVar9] - 0x3a));
  if (param_1[lVar9] == 0x2e) {
    do {
      lVar9 = uVar4 + 1;
      uVar4 = uVar4 + 1;
    } while (0xf5 < (byte)(param_1[lVar9] - 0x3a));
    *param_2 = 0x98;
  }
  uVar6 = (ulonglong)(int)uVar4;
  bVar10 = param_1[uVar6];
  if (((bVar10 | 0x20) == 0x65) &&
     ((bVar7 = param_1[uVar6 + 1], 0xf5 < (byte)(bVar7 - 0x3a) ||
      (((bVar7 == 0x2d || (bVar7 == 0x2b)) && (0xf5 < (byte)(param_1[uVar6 + 2] - 0x3a))))))) {
    lVar9 = uVar4 << 0x20;
    uVar4 = (lVar9 + 0x200000000 >> 0x20) - 1;
    lVar9 = lVar9 + 0x100000000;
    do {
      lVar2 = uVar4 + 1;
      uVar4 = uVar4 + 1;
      lVar9 = lVar9 + 0x100000000;
    } while (0xf5 < (byte)(param_1[lVar2] - 0x3a));
    *param_2 = 0x98;
    uVar6 = lVar9 >> 0x20;
    bVar10 = param_1[uVar6];
  }
  if (((&DAT_1400fd560)[bVar10] & 0x46) == 0) {
    return uVar4;
  }
  pbVar5 = param_1 + uVar6;
  uVar6 = uVar6 & 0xffffffff;
  do {
    pbVar5 = pbVar5 + 1;
    *param_2 = 0xb7;
    uVar6 = (ulonglong)((int)uVar6 + 1);
  } while (((&DAT_1400fd560)[*pbVar5] & 0x46) != 0);
  return uVar6;
  while ((uVar4 = (ulonglong)((int)uVar6 + 1), uVar11 != 0x29 &&
         (((&DAT_1400fd560)[uVar11] & 1) == 0))) {
LAB_140053362:
    uVar6 = uVar4;
    pbVar5 = pbVar5 + 1;
    uVar11 = (ulonglong)*pbVar5;
    if (uVar11 == 0) goto LAB_14005338e;
  }
  if (*pbVar5 == 0x29) {
    return uVar4;
  }
LAB_14005338e:
  *param_2 = 0xb7;
  return uVar6;
}

