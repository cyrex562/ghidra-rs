
int FUN_140033c30(byte *param_1,double *param_2,uint param_3,byte param_4)

{
  byte bVar1;
  byte bVar2;
  bool bVar3;
  bool bVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  int iVar8;
  longlong lVar9;
  byte *pbVar10;
  ulonglong uVar11;
  byte *pbVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  longlong lVar20;
  double dVar21;
  
  *param_2 = 0.0;
  if (param_3 != 0) {
    if (param_4 == 1) {
      lVar20 = 1;
      iVar13 = 1;
      pbVar12 = param_1;
    }
    else {
      uVar18 = 3 - param_4;
      uVar11 = (ulonglong)uVar18;
      iVar13 = 1;
      if ((int)uVar18 < (int)(param_3 & 0xfffffffe)) {
        uVar11 = (ulonglong)(int)(3 - (uint)param_4);
        do {
          if (param_1[uVar11] != 0) {
            iVar13 = -100;
            goto LAB_140033cbe;
          }
          uVar11 = uVar11 + 2;
        } while ((longlong)uVar11 < (longlong)(int)(param_3 & 0xfffffffe));
        iVar13 = 1;
      }
LAB_140033cbe:
      param_3 = (uint)uVar11 ^ 1;
      pbVar12 = param_1 + (param_4 & 1);
      lVar20 = 2;
    }
    pbVar10 = param_1 + (int)param_3;
    for (; pbVar12 < pbVar10; pbVar12 = pbVar12 + lVar20) {
      bVar1 = *pbVar12;
      if (((&DAT_1400fd560)[bVar1] & 1) == 0) {
        iVar14 = 0;
        lVar9 = 0;
        if ((bVar1 - 0x2b & 0xfd) == 0) {
          lVar9 = lVar20;
        }
        pbVar12 = pbVar12 + lVar9;
        bVar3 = true;
        if (pbVar10 <= pbVar12) goto LAB_140033f01;
        iVar14 = 0;
        iVar8 = 0;
        lVar9 = 0;
        goto LAB_140033d5d;
      }
    }
  }
  return 0;
LAB_140033d5d:
  bVar2 = *pbVar12;
  if (0xf5 < (byte)(bVar2 - 0x3a)) {
    lVar9 = (ulonglong)(bVar2 & 0xf) + lVar9 * 10;
    pbVar12 = pbVar12 + lVar20;
    if (0xcccccccccccccca < lVar9) {
      for (; (pbVar12 < pbVar10 && (0xf5 < (byte)(*pbVar12 - 0x3a))); pbVar12 = pbVar12 + lVar20) {
        iVar8 = iVar8 + 1;
      }
    }
    iVar14 = iVar14 + 1;
    if (pbVar10 <= pbVar12) goto LAB_140033e2f;
    goto LAB_140033d5d;
  }
  if (bVar2 == 0x2e) {
    iVar13 = iVar13 + 1;
    while ((pbVar12 = pbVar12 + lVar20, pbVar12 < pbVar10 && (0xf5 < (byte)(*pbVar12 - 0x3a)))) {
      if (lVar9 < 0xccccccccccccccb) {
        lVar9 = (ulonglong)(*pbVar12 & 0xf) + lVar9 * 10;
        iVar8 = iVar8 + -1;
        iVar14 = iVar14 + 1;
      }
    }
  }
  if (pbVar12 < pbVar10) {
    if ((*pbVar12 | 0x20) == 0x65) {
      pbVar12 = pbVar12 + lVar20;
      iVar13 = iVar13 + 1;
      if (pbVar10 <= pbVar12) {
        iVar15 = 0;
        iVar17 = 1;
        bVar3 = false;
        goto LAB_140033e3d;
      }
      iVar17 = 1;
      if (*pbVar12 == 0x2b) {
        pbVar12 = pbVar12 + lVar20;
      }
      else if (*pbVar12 == 0x2d) {
        pbVar12 = pbVar12 + lVar20;
        iVar17 = -1;
      }
      iVar15 = 0;
      if ((pbVar12 < pbVar10) && (0xf5 < (byte)(*pbVar12 - 0x3a))) {
        iVar15 = *pbVar12 - 0x30;
        while ((pbVar12 = pbVar12 + lVar20, pbVar12 < pbVar10 && (0xf5 < (byte)(*pbVar12 - 0x3a))))
        {
          bVar3 = 9999 < iVar15;
          iVar15 = (*pbVar12 - 0x30) + iVar15 * 10;
          if (bVar3) {
            iVar15 = 10000;
          }
        }
        goto LAB_140034033;
      }
      bVar3 = false;
    }
    else {
      iVar15 = 0;
      iVar17 = 1;
LAB_140034033:
      bVar3 = true;
    }
    if (pbVar12 < pbVar10) {
      do {
        if (((&DAT_1400fd560)[*pbVar12] & 1) == 0) break;
        pbVar12 = pbVar12 + lVar20;
      } while (pbVar12 < pbVar10);
    }
  }
  else {
LAB_140033e2f:
    iVar15 = 0;
    iVar17 = 1;
    bVar3 = true;
  }
LAB_140033e3d:
  if (lVar9 == 0) {
LAB_140033f01:
    if (bVar1 == 0x2d) {
      dVar21 = -0.0;
    }
    else {
      dVar21 = 0.0;
    }
    goto LAB_140033fdb;
  }
  uVar16 = iVar15 * iVar17 + iVar8;
  uVar18 = -uVar16;
  if ((int)-uVar16 < 0) {
    uVar18 = uVar16;
  }
  uVar19 = uVar18;
  if (uVar16 == 0) {
LAB_140033edd:
    lVar20 = -lVar9;
    if (bVar1 != 0x2d) {
      lVar20 = lVar9;
    }
    uVar19 = uVar18;
    if (uVar18 == 0) {
      dVar21 = (double)lVar20;
      goto LAB_140033fdb;
    }
  }
  else {
    while( true ) {
      while ((int)uVar16 < 0) {
        uVar11 = lVar9 * -0x3333333333333333 + 0x1999999999999998;
        if (0x1999999999999998 < (uVar11 >> 1 | (ulonglong)((uVar11 & 1) != 0) << 0x3f))
        goto LAB_140033f1d;
        lVar9 = lVar9 / 10;
        uVar18 = uVar19 - 1;
        bVar4 = (int)uVar19 < 1;
        uVar19 = uVar18;
        if (uVar18 == 0 || bVar4) goto LAB_140033edd;
      }
      if (0xccccccccccccccb < lVar9) break;
      lVar9 = lVar9 * 10;
      uVar18 = uVar19 - 1;
      bVar4 = (int)uVar19 < 1;
      uVar19 = uVar18;
      if (uVar18 == 0 || bVar4) goto LAB_140033edd;
    }
LAB_140033f1d:
    lVar20 = -lVar9;
    if (bVar1 != 0x2d) {
      lVar20 = lVar9;
    }
    if (0x133 < uVar19) {
      if (uVar19 < 0x156) {
        fVar6 = 10.0;
        if ((uVar19 & 1) == 0) {
          fVar6 = 1.0;
        }
        fVar5 = 10.0;
        uVar18 = uVar19 - 0x134 >> 1;
        fVar7 = fVar6;
        if (uVar18 != 0) {
          do {
            fVar5 = fVar5 * fVar5;
            fVar6 = fVar7 * fVar5;
            if ((uVar18 & 1) == 0) {
              fVar6 = fVar7;
            }
            uVar18 = uVar18 >> 1;
            fVar7 = fVar6;
          } while (uVar18 != 0);
        }
        if ((int)uVar16 < 0) {
          dVar21 = (double)((float)lVar20 / fVar6) / 1e+308;
        }
        else {
          dVar21 = (double)((float)lVar20 * fVar6) * 1e+308;
        }
      }
      else if ((int)uVar16 < 0) {
        dVar21 = (double)((ulonglong)(double)lVar20 & 0x8000000000000000);
      }
      else {
        dVar21 = (double)((float)lVar20 * INFINITY);
      }
      goto LAB_140033fdb;
    }
  }
  fVar6 = 10.0;
  if ((uVar19 & 1) == 0) {
    fVar6 = 1.0;
  }
  fVar5 = 10.0;
  uVar19 = uVar19 >> 1;
  fVar7 = fVar6;
  if (uVar19 != 0) {
    do {
      fVar5 = fVar5 * fVar5;
      fVar6 = fVar7 * fVar5;
      if ((uVar19 & 1) == 0) {
        fVar6 = fVar7;
      }
      uVar19 = uVar19 >> 1;
      fVar7 = fVar6;
    } while (uVar19 != 0);
  }
  if ((int)uVar16 < 0) {
    fVar6 = (float)lVar20 / fVar6;
  }
  else {
    fVar6 = (float)lVar20 * fVar6;
  }
  dVar21 = (double)fVar6;
LAB_140033fdb:
  *param_2 = dVar21;
  if ((((bVar3) && (pbVar12 == pbVar10)) && (0 < iVar14)) && (0 < iVar13)) {
    return iVar13;
  }
  if (((1 < iVar13) && (bVar3 || iVar13 == 3)) && (0 < iVar14)) {
    return -1;
  }
  return 0;
}

