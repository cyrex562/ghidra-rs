
uint FUN_140053110(longlong *param_1,uint *param_2,uint *param_3,longlong *param_4,uint param_5)

{
  byte bVar1;
  byte *pbVar2;
  bool bVar3;
  bool bVar4;
  longlong lVar5;
  byte *pbVar6;
  byte bVar7;
  uint uVar8;
  lconv *plVar9;
  undefined8 *puVar10;
  uint *puVar11;
  undefined8 uVar12;
  int *piVar13;
  int iVar14;
  uint uVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  ulonglong uVar19;
  int iVar20;
  uint uVar21;
  byte *pbVar22;
  byte *pbVar23;
  byte *pbVar24;
  byte *pbVar25;
  longlong lVar26;
  uint uVar27;
  byte *pbVar28;
  uint uVar29;
  uint *puVar30;
  uint uVar31;
  bool bVar32;
  
  plVar9 = localeconv();
  pbVar2 = (byte *)plVar9->decimal_point;
  *param_4 = 0;
  pbVar28 = (byte *)(*param_1 + 1);
  iVar14 = -1;
  do {
    bVar7 = pbVar28[1];
    pbVar28 = pbVar28 + 1;
    iVar14 = iVar14 + 1;
  } while ((ulonglong)bVar7 == 0x30);
  pbVar24 = pbVar28;
  if ((&DAT_14006f120)[bVar7] == '\0') {
    bVar1 = *pbVar2;
    pbVar22 = pbVar28;
    if (bVar1 == 0) {
      bVar32 = false;
      uVar27 = 0;
    }
    else {
      pbVar23 = pbVar2;
      do {
        pbVar23 = pbVar23 + 1;
        if (*pbVar22 != bVar1) {
          uVar27 = 0;
          bVar32 = true;
          goto LAB_1400532be;
        }
        bVar1 = *pbVar23;
        pbVar22 = pbVar22 + 1;
      } while (bVar1 != 0);
      bVar7 = *pbVar22;
      if ((&DAT_14006f120)[bVar7] != '\0') {
        bVar32 = false;
        pbVar24 = pbVar22;
        if (bVar7 == 0x30) {
          do {
            pbVar28 = pbVar24 + 1;
            pbVar24 = pbVar24 + 1;
          } while ((ulonglong)*pbVar28 == 0x30);
          bVar32 = (&DAT_14006f120)[*pbVar28] == '\0';
        }
        goto LAB_14005318a;
      }
      bVar32 = false;
      uVar27 = 0;
    }
  }
  else {
    pbVar22 = (byte *)0x0;
    bVar32 = false;
LAB_14005318a:
    pbVar23 = pbVar24;
    pbVar6 = pbVar24 + -1;
    do {
      pbVar25 = pbVar6;
      pbVar28 = pbVar23;
      bVar7 = *pbVar28;
      pbVar23 = pbVar28 + 1;
      pbVar6 = pbVar25 + 1;
    } while ((&DAT_14006f120)[bVar7] != '\0');
    if ((pbVar22 == (byte *)0x0) && (bVar7 == *pbVar2)) {
      lVar26 = 1;
      bVar1 = pbVar2[1];
      while (bVar1 != 0) {
        if (pbVar28[lVar26] != bVar1) goto LAB_14005329f;
        lVar5 = lVar26 + 1;
        lVar26 = lVar26 + 1;
        bVar1 = pbVar2[lVar5];
      }
      pbVar22 = pbVar28 + lVar26;
      pbVar28 = pbVar25 + lVar26;
      do {
        bVar7 = pbVar28[1];
        pbVar28 = pbVar28 + 1;
      } while ((&DAT_14006f120)[bVar7] != '\0');
LAB_14005328b:
      uVar27 = ((int)pbVar22 - (int)pbVar28) * 4;
      iVar14 = 1;
    }
    else {
      if (pbVar22 != (byte *)0x0) goto LAB_14005328b;
LAB_14005329f:
      uVar27 = 0;
      iVar14 = 1;
    }
LAB_1400532be:
    bVar32 = !bVar32;
    pbVar22 = pbVar28;
    pbVar28 = pbVar24;
  }
  bVar3 = true;
  pbVar24 = pbVar22;
  if ((bVar7 | 0x20) == 0x70) {
    bVar7 = pbVar22[1];
    bVar4 = false;
    if (bVar7 == 0x2b) {
LAB_1400532fa:
      bVar7 = pbVar22[2];
      lVar26 = 2;
    }
    else {
      if (bVar7 == 0x2d) {
        bVar4 = true;
        goto LAB_1400532fa;
      }
      lVar26 = 1;
    }
    bVar7 = (&DAT_14006f120)[bVar7];
    uVar8 = (uint)bVar7;
    if (0xe6 < (byte)(bVar7 - 0x1a)) {
      uVar29 = bVar7 - 0x10;
      pbVar24 = pbVar22 + lVar26 + 1;
      bVar7 = (&DAT_14006f120)[pbVar22[lVar26 + 1]];
      if ((byte)(bVar7 - 1) < 0x19) {
        bVar3 = false;
        do {
          uVar31 = uVar29;
          uVar8 = (uint)bVar7;
          if (0x7ffffff < uVar31) {
            bVar3 = true;
          }
          uVar29 = (uVar8 + uVar31 * 10) - 0x10;
          pbVar23 = pbVar24 + 1;
          pbVar24 = pbVar24 + 1;
          bVar7 = (&DAT_14006f120)[*pbVar23];
        } while ((byte)(bVar7 - 1) < 0x19);
        uVar8 = uVar8 + uVar31 * 10;
        bVar3 = !bVar3;
      }
      uVar8 = 0x10 - uVar8;
      if (!bVar4) {
        uVar8 = uVar29;
      }
      uVar27 = uVar27 + uVar8;
    }
  }
  else {
    bVar4 = false;
  }
  pbVar23 = pbVar28 + -1;
  if (iVar14 != 0) {
    pbVar23 = pbVar24;
  }
  *param_1 = (longlong)pbVar23;
  if (!bVar32) {
    return 0;
  }
  if (bVar3) {
    uVar8 = ~(uint)pbVar28 + (int)pbVar22;
    uVar29 = 0;
    iVar14 = 0;
    if (7 < (int)uVar8) {
      iVar14 = 0;
      pbVar23 = (byte *)(ulonglong)uVar8;
      do {
        iVar14 = iVar14 + 1;
        pbVar23 = (byte *)((ulonglong)pbVar23 >> 1);
        bVar32 = 0xf < uVar8;
        uVar8 = (uint)pbVar23;
      } while (bVar32);
    }
    puVar10 = FUN_140051ef0(iVar14);
    puVar30 = (uint *)(puVar10 + 3);
    puVar11 = puVar30;
    if (pbVar28 < pbVar22) {
      uVar8 = FUN_14000f200((longlong)(pbVar2 + 1));
      pbVar23 = (byte *)(ulonglong)uVar8;
      uVar29 = 0;
      iVar14 = 0;
      do {
        pbVar22 = pbVar22 + -1;
        while (bVar7 = *pbVar22, bVar7 == pbVar2[(longlong)pbVar23]) {
          pbVar24 = pbVar22 + ~(ulonglong)pbVar23 + 1;
          pbVar22 = pbVar22 + ~(ulonglong)pbVar23;
          if (pbVar24 <= pbVar28) goto LAB_1400534ba;
        }
        if (iVar14 == 0x20) {
          *puVar11 = uVar29;
          puVar11 = puVar11 + 1;
          bVar7 = *pbVar22;
          iVar14 = 0;
          uVar29 = 0;
        }
        uVar29 = uVar29 | ((byte)(&DAT_14006f120)[bVar7] & 0xf) << ((byte)iVar14 & 0x1f);
        iVar14 = iVar14 + 4;
      } while (pbVar28 < pbVar22);
    }
LAB_1400534ba:
    *puVar11 = uVar29;
    iVar14 = (int)((ulonglong)((longlong)puVar11 + (4 - (longlong)puVar30)) >> 2);
    *(int *)((longlong)puVar10 + 0x14) = iVar14;
    uVar8 = 0x1f;
    if (uVar29 != 0) {
      for (; uVar29 >> uVar8 == 0; uVar8 = uVar8 - 1) {
      }
    }
    iVar14 = iVar14 * 0x20 - (uVar8 ^ 0x1f);
    uVar8 = *param_2;
    uVar29 = iVar14 - uVar8;
    if (uVar29 == 0 || iVar14 < (int)uVar8) {
      uVar31 = 0;
      if (iVar14 < (int)uVar8) {
        uVar29 = uVar8 - iVar14;
        pbVar23 = (byte *)(ulonglong)uVar29;
        puVar10 = FUN_1400526f0(puVar10,uVar29);
        uVar27 = uVar27 - uVar29;
        puVar30 = (uint *)(puVar10 + 3);
        if ((int)uVar27 <= (int)param_2[2]) goto LAB_1400535cf;
      }
      else if ((int)uVar27 <= (int)param_2[2]) {
LAB_1400535cf:
        uVar29 = param_2[1];
        uVar21 = 1;
        uVar17 = uVar29 - uVar27;
        if (uVar17 == 0 || (int)uVar29 < (int)uVar27) {
          uVar17 = uVar27;
          uVar15 = uVar8;
LAB_140053658:
          if (uVar31 == 0) goto LAB_140053698;
        }
        else {
          uVar15 = uVar8 - uVar17;
          if (uVar15 == 0 || (int)uVar8 < (int)uVar17) {
            uVar27 = param_2[3];
            if (uVar27 == 3) {
joined_r0x000140053955:
              if (param_5 != 0) goto LAB_140053957;
            }
            else if (uVar27 == 2) {
              if (param_5 == 0) goto LAB_140053957;
            }
            else if ((uVar27 == 1) && (uVar8 == uVar17)) {
              if (uVar31 == 0 && 1 < (int)uVar8) {
                uVar12 = FUN_140053090((longlong)puVar10,uVar8 - 1);
                param_5 = (uint)uVar12;
                goto joined_r0x000140053955;
              }
LAB_140053957:
              *(undefined4 *)((longlong)puVar10 + 0x14) = 1;
              *puVar30 = 1;
LAB_1400536c9:
              *param_4 = (longlong)puVar10;
              *param_3 = param_2[1];
              piVar13 = _errno();
              *piVar13 = 0x22;
              return 0x62;
            }
            FUN_140052090(puVar10);
LAB_14005392c:
            piVar13 = _errno();
            *piVar13 = 0x22;
            return 0x50;
          }
          uVar8 = uVar17 - 1;
          bVar32 = uVar31 == 0;
          uVar31 = 1;
          if ((bVar32) && (uVar31 = 0, 1 < (int)uVar17)) {
            uVar12 = FUN_140053090((longlong)puVar10,uVar8);
            uVar31 = (uint)uVar12;
          }
          uVar18 = puVar30[(int)uVar8 >> 5];
          FUN_140053e40((longlong)puVar10,uVar17);
          uVar17 = param_2[1];
          uVar21 = 2;
          if ((uVar18 >> (uVar8 & 0x1f) & 1) == 0) {
            goto LAB_140053658;
          }
          uVar31 = uVar31 | 2;
        }
        uVar8 = param_2[3];
        uVar18 = param_5;
        if (uVar8 == 3) {
joined_r0x000140053687:
          if (uVar18 != 0) {
            iVar14 = *(int *)((longlong)puVar10 + 0x14);
            puVar10 = (undefined8 *)FUN_14004fa50(puVar10);
            if ((int)uVar27 < (int)uVar29) {
              uVar21 = 0x22;
              if (uVar15 == *param_2 - 1) {
                uVar21 = 0x22 - ((*(uint *)((longlong)puVar10 +
                                           (longlong)((int)uVar15 >> 5) * 4 + 0x18) >>
                                  (uVar15 & 0x1f) & 1) != 0);
              }
              goto LAB_140053698;
            }
            if (*(int *)((longlong)puVar10 + 0x14) <= iVar14) {
              uVar21 = 0x21;
              if ((uVar15 & 0x1f) == 0) goto LAB_140053698;
              puVar11 = (uint *)((longlong)puVar10 + (longlong)iVar14 * 4 + 0x14);
              uVar27 = 0x1f;
              if (*puVar11 != 0) {
                for (; *puVar11 >> uVar27 == 0; uVar27 = uVar27 - 1) {
                }
              }
              if (0x20 - (uVar15 & 0x1f) <= (uVar27 ^ 0x1f)) goto LAB_140053698;
            }
            pbVar23 = (byte *)0x0;
            FUN_140053e40((longlong)puVar10,1);
            if ((int)uVar17 < (int)param_2[2]) {
              uVar17 = uVar17 + 1;
              uVar21 = 0x21;
              goto LAB_140053698;
            }
            goto LAB_140053777;
          }
        }
        else {
          if (uVar8 == 2) {
            uVar18 = 1 - param_5;
            goto joined_r0x000140053687;
          }
          if ((uVar8 == 1) && ((uVar31 & 2) != 0)) {
            uVar18 = (uVar31 | *puVar30) & 1;
            goto joined_r0x000140053687;
          }
        }
        uVar21 = uVar21 | 0x10;
LAB_140053698:
        *param_4 = (longlong)puVar10;
        *param_3 = uVar17;
        return uVar21;
      }
    }
    else {
      uVar12 = FUN_140053090((longlong)puVar10,uVar29);
      if ((int)uVar12 == 0) {
        uVar31 = 0;
      }
      else {
        uVar17 = uVar29 - 1;
        if ((puVar30[(int)uVar17 >> 5] >> (uVar17 & 0x1f) & 1) == 0) {
          uVar31 = 1;
        }
        else {
          uVar31 = 2;
          if (1 < (int)uVar29) {
            uVar12 = FUN_140053090((longlong)puVar10,uVar17);
            uVar31 = 3 - ((int)uVar12 == 0);
          }
        }
      }
      pbVar23 = (byte *)(ulonglong)uVar29;
      FUN_140053e40((longlong)puVar10,uVar29);
      uVar27 = uVar27 + uVar29;
      if ((int)uVar27 <= (int)param_2[2]) goto LAB_1400535cf;
    }
LAB_140053777:
    FUN_140052090(puVar10);
  }
  else {
    uVar27 = param_2[3];
    if (bVar4) {
      if (uVar27 == 3) {
        if (param_5 == 0) goto LAB_14005392c;
      }
      else if ((uVar27 != 2) || (param_5 != 0)) goto LAB_14005392c;
      puVar10 = FUN_140051ef0(0);
      *(undefined8 *)((longlong)puVar10 + 0x14) = 0x100000001;
      goto LAB_1400536c9;
    }
    if (uVar27 != 1) {
      if (uVar27 == 3) {
        if (param_5 == 0) goto LAB_1400537c2;
      }
      else if ((uVar27 != 2) || (param_5 != 0)) goto LAB_1400537c2;
    }
  }
  piVar13 = _errno();
  *piVar13 = 0x22;
  uVar27 = param_2[3];
  if (uVar27 != 0) {
    if (uVar27 == 2) {
      if (param_5 == 0) {
        return 0xa3;
      }
    }
    else {
      if (uVar27 != 3) {
        return 0xa3;
      }
      if (param_5 != 0) {
        return 0xa3;
      }
    }
  }
LAB_1400537c2:
  uVar27 = (int)*param_2 >> 5;
  uVar8 = *param_2 & 0x1f;
  iVar20 = (uVar8 != 0) + uVar27;
  iVar16 = -1;
  iVar14 = iVar20;
  do {
    iVar14 = iVar14 >> 1;
    iVar16 = iVar16 + 1;
  } while (iVar14 != 0);
  puVar10 = FUN_140051ef0(iVar16);
  *param_4 = (longlong)puVar10;
  *(int *)((longlong)puVar10 + 0x14) = iVar20;
  if ((int)uVar27 < 1) {
    uVar19 = 0;
  }
  else {
    uVar19 = (ulonglong)uVar27;
    FUN_14000f280((undefined1 (*) [16])(puVar10 + 3),
                  (uint)CONCAT71((int7)((ulonglong)pbVar23 >> 8),0xff),uVar19 * 4);
  }
  if (uVar8 != 0) {
    *(uint *)((longlong)puVar10 + uVar19 * 4 + 0x18) = 0xffffffff >> (-(char)uVar8 & 0x1fU);
  }
  *param_3 = param_2[2];
  return 0x11;
}

