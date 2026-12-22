
int sqlite3AtoF(byte *param_1,double *param_2,uint param_3,uint param_4)

{
  byte bVar1;
  float fVar2;
  float fVar3;
  bool bVar4;
  int iVar5;
  byte *pbVar6;
  long lVar7;
  ulong uVar8;
  long lVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  double dVar19;
  
  *param_2 = 0.0;
  if (param_3 != 0) {
    if ((char)param_4 == '\x01') {
      iVar16 = 1;
      lVar7 = 1;
      pbVar6 = param_1;
    }
    else {
      param_3 = param_3 & 0xfffffffe;
      uVar12 = 3 - (param_4 & 0xff);
      if ((int)uVar12 < (int)param_3) {
        pbVar6 = param_1 + (int)uVar12;
        do {
          if (*pbVar6 != 0) {
            if ((int)uVar12 < (int)param_3) {
              iVar16 = -100;
              goto LAB_00402c52;
            }
            break;
          }
          uVar12 = uVar12 + 2;
          pbVar6 = pbVar6 + 2;
        } while ((int)uVar12 < (int)param_3);
      }
      iVar16 = 1;
LAB_00402c52:
      param_3 = uVar12 ^ 1;
      lVar7 = 2;
      pbVar6 = param_1 + (param_4 & 1);
    }
    param_1 = param_1 + (int)param_3;
    if (pbVar6 < param_1) {
      iVar5 = (int)lVar7;
      do {
        if ((sqlite3CtypeMap[*pbVar6] & 1) == 0) {
          if (param_1 <= pbVar6) {
            return 0;
          }
          if (*pbVar6 == 0x2d) {
            iVar18 = -1;
            pbVar6 = pbVar6 + iVar5;
            if (param_1 <= pbVar6) {
              *param_2 = -0.0;
              return 0;
            }
          }
          else {
            iVar18 = 1;
            if ((*pbVar6 == 0x2b) && (pbVar6 = pbVar6 + iVar5, param_1 <= pbVar6)) {
              return 0;
            }
          }
          iVar14 = 0;
          uVar12 = 0;
          lVar9 = 0;
          goto LAB_00402d09;
        }
        pbVar6 = pbVar6 + iVar5;
      } while (pbVar6 < param_1);
    }
  }
  return 0;
  while( true ) {
    pbVar6 = pbVar6 + iVar5;
    iVar14 = iVar14 + 1;
    lVar9 = (long)((char)bVar1 + -0x30) + lVar9 * 10;
    if (0xcccccccccccccca < lVar9) {
      while( true ) {
        if (param_1 <= pbVar6) {
          uVar10 = 1;
          goto LAB_00402d5a;
        }
        if ((sqlite3CtypeMap[*pbVar6] & 4) == 0) break;
        pbVar6 = pbVar6 + iVar5;
        uVar12 = uVar12 + 1;
      }
    }
    if (param_1 <= pbVar6) break;
LAB_00402d09:
    bVar1 = *pbVar6;
    iVar17 = iVar16;
    if ((sqlite3CtypeMap[bVar1] & 4) == 0) {
      if (pbVar6 < param_1) {
        if (bVar1 != 0x2e) {
          if ((bVar1 & 0xdf) != 0x45) {
            uVar10 = 1;
            goto LAB_00403068;
          }
          iVar16 = iVar16 + 1;
          pbVar6 = pbVar6 + iVar5;
          if (pbVar6 < param_1) goto LAB_00402df1;
          uVar10 = 0;
          goto LAB_00402e8d;
        }
        iVar17 = iVar16 + 1;
        pbVar6 = pbVar6 + iVar5;
        if (pbVar6 < param_1) goto LAB_004031c7;
      }
      break;
    }
  }
  iVar16 = iVar17;
  uVar10 = 1;
  goto LAB_00402e8d;
LAB_00402df1:
  iVar17 = iVar16;
  if (*pbVar6 == 0x2d) {
    iVar16 = -1;
LAB_0040326b:
    pbVar6 = pbVar6 + iVar5;
    if (param_1 <= pbVar6) {
      uVar10 = 0;
      goto LAB_00403071;
    }
  }
  else {
    iVar16 = 1;
    if (*pbVar6 == 0x2b) goto LAB_0040326b;
  }
  uVar10 = 0;
  iVar11 = 0;
  do {
    if ((sqlite3CtypeMap[*pbVar6] & 4) == 0) {
      lVar7 = (long)iVar5;
      uVar12 = uVar12 + iVar11 * iVar16;
      goto joined_r0x0040316a;
    }
    if (iVar11 < 10000) {
      iVar11 = (char)*pbVar6 + -0x30 + iVar11 * 10;
    }
    else {
      iVar11 = 10000;
    }
    pbVar6 = pbVar6 + iVar5;
    uVar10 = 1;
  } while (pbVar6 < param_1);
  uVar12 = uVar12 + iVar11 * iVar16;
  goto LAB_00403071;
joined_r0x0040316a:
  if (param_1 <= pbVar6) goto LAB_00403071;
LAB_00403068:
  if ((sqlite3CtypeMap[*pbVar6] & 1) == 0) goto LAB_00403071;
  pbVar6 = pbVar6 + lVar7;
  goto joined_r0x0040316a;
LAB_00402f30:
  if (iVar18 == -1) {
    lVar9 = -lVar9;
  }
  uVar15 = (uint)(0 < iVar14);
  bVar4 = param_1 == pbVar6 && 0 < iVar14;
  if ((int)uVar12 < 0x134) {
    fVar3 = 1.0;
    fVar2 = 10.0;
    for (; ((uVar12 & 1) == 0 || (fVar3 = fVar3 * fVar2, (int)uVar12 >> 1 != 0));
        uVar12 = (int)uVar12 >> 1) {
      fVar2 = fVar2 * fVar2;
    }
    if (iVar5 == -1) {
      dVar19 = (double)((float)lVar9 / fVar3);
    }
    else {
      dVar19 = (double)((float)lVar9 * fVar3);
    }
  }
  else {
    if ((int)uVar12 < 0x156) {
      fVar3 = 1.0;
      uVar12 = uVar12 - 0x134;
      fVar2 = 10.0;
      do {
        uVar13 = uVar12;
        if ((uVar12 & 1) == 0) goto LAB_00402fa5;
        do {
          fVar3 = fVar3 * fVar2;
          uVar13 = uVar12;
LAB_00402fa5:
          uVar12 = (int)uVar13 >> 1;
          if (uVar12 == 0) {
            if (iVar5 == -1) {
              dVar19 = (double)((float)lVar9 / fVar3) / 1e+308;
            }
            else {
              dVar19 = (double)((float)lVar9 * fVar3) * 1e+308;
            }
            goto LAB_00402ec0;
          }
          fVar2 = fVar2 * fVar2;
        } while ((uVar12 & 1) != 0);
        fVar2 = fVar2 * fVar2;
        uVar12 = (int)uVar13 >> 2;
      } while( true );
    }
    if (iVar5 == -1) {
      dVar19 = (double)lVar9 * 0.0;
    }
    else {
      dVar19 = (double)((float)lVar9 * INFINITY);
    }
  }
  goto LAB_00402ec0;
  while( true ) {
    if (lVar9 < 0xccccccccccccccb) {
      uVar12 = uVar12 - 1;
      iVar14 = iVar14 + 1;
      lVar9 = (long)((char)bVar1 + -0x30) + lVar9 * 10;
    }
    pbVar6 = pbVar6 + iVar5;
    if (param_1 <= pbVar6) break;
LAB_004031c7:
    bVar1 = *pbVar6;
    if ((sqlite3CtypeMap[bVar1] & 4) == 0) {
      uVar10 = 1;
      if (param_1 <= pbVar6) goto LAB_00403071;
      if ((bVar1 & 0xdf) != 0x45) goto LAB_00403068;
      pbVar6 = pbVar6 + iVar5;
      iVar16 = iVar16 + 2;
      uVar10 = 0;
      iVar17 = iVar16;
      if (pbVar6 < param_1) goto LAB_00402df1;
      goto LAB_00403071;
    }
  }
  uVar10 = 1;
LAB_00403071:
  iVar16 = iVar17;
  if ((int)uVar12 < 0) {
    if (lVar9 != 0) {
      uVar12 = -uVar12;
      iVar5 = -1;
      do {
        uVar8 = lVar9 * -0x3333333333333333 + 0x1999999999999998;
        if (0x1999999999999998 < (uVar8 >> 1 | (ulong)((uVar8 & 1) != 0) << 0x3f))
        goto LAB_00402f30;
        lVar9 = lVar9 / 10;
        if (uVar12 - 1 == 0) break;
        uVar8 = lVar9 * -0x3333333333333333 + 0x1999999999999998;
        if (0x1999999999999998 < (uVar8 >> 1 | (ulong)((uVar8 & 1) != 0) << 0x3f)) {
          iVar5 = -1;
          uVar12 = uVar12 - 1;
          goto LAB_00402f30;
        }
        lVar9 = lVar9 / 10;
        uVar12 = uVar12 - 2;
      } while (uVar12 != 0);
LAB_00403217:
      if (iVar18 == -1) {
        lVar9 = -lVar9;
      }
      goto LAB_00403221;
    }
  }
  else {
LAB_00402e8d:
    if (lVar9 != 0) {
LAB_00402d5a:
      iVar5 = 1;
      lVar7 = lVar9;
      if (uVar12 != 0) {
        do {
          lVar9 = lVar7;
          if (0xccccccccccccccb < lVar7) goto LAB_00402f30;
          lVar9 = lVar7 * 10;
          if (uVar12 - 1 == 0) break;
          if (0xccccccccccccccb < lVar9) {
            uVar12 = uVar12 - 1;
            goto LAB_00402f30;
          }
          lVar9 = lVar7 * 100;
          uVar12 = uVar12 - 2;
          lVar7 = lVar9;
        } while (uVar12 != 0);
        goto LAB_00403217;
      }
      if (iVar18 == -1) {
        lVar9 = -lVar9;
      }
LAB_00403221:
      dVar19 = (double)lVar9;
      uVar15 = (uint)(0 < iVar14);
      bVar4 = param_1 == pbVar6 && 0 < iVar14;
      goto LAB_00402ec0;
    }
  }
  dVar19 = 0.0;
  uVar15 = (uint)(0 < iVar14);
  bVar4 = param_1 == pbVar6 && 0 < iVar14;
  if (iVar18 == -1) {
    dVar19 = -0.0;
  }
LAB_00402ec0:
  *param_2 = dVar19;
  if (bVar4) {
    if ((iVar16 < 1) || ((char)uVar10 == '\0')) {
      if (iVar16 < 2) {
        return 0;
      }
      iVar16 = -(iVar16 == 3 | uVar10);
    }
    return iVar16;
  }
  if (iVar16 < 2) {
    return 0;
  }
  return -((iVar16 == 3 | uVar10) & uVar15);
}

