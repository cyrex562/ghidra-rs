
void FUN_14005b500(longlong *param_1,undefined8 *param_2,longlong *param_3)

{
  undefined8 *puVar1;
  longlong lVar2;
  longlong lVar3;
  undefined *puVar4;
  undefined8 uVar5;
  byte bVar6;
  uint uVar7;
  uint uVar8;
  undefined8 *puVar9;
  byte *pbVar10;
  ulonglong uVar11;
  int iVar12;
  int iVar13;
  longlong lVar14;
  char *pcVar15;
  byte bVar16;
  ulonglong uVar17;
  byte *pbVar18;
  char *pcVar19;
  longlong lVar20;
  char cVar21;
  char cVar22;
  byte bVar23;
  longlong lVar24;
  
  lVar2 = param_1[0x27];
  if (lVar2 == 0) {
    return;
  }
  lVar3 = *param_1;
  if (*(int *)(lVar3 + 0x90) <= (int)*(short *)(lVar2 + 0x36)) {
    FUN_1400117e0(param_1);
    return;
  }
  if (((*(byte *)((longlong)param_1 + 0x10c) < 2) && (uVar8 = *(uint *)(param_2 + 1), 1 < uVar8)) &&
     (pbVar18 = (byte *)*param_2, (char)(&DAT_1400fd560)[*pbVar18] < '\0')) {
    if (1 < uVar8 - 1) {
      uVar17 = 1;
      do {
        if ((char)(&DAT_1400fd560)[pbVar18[uVar17]] < '\0') goto LAB_14005b5b5;
        uVar17 = uVar17 + 1;
      } while (uVar8 - 1 != uVar17);
    }
    *(uint *)(param_2 + 1) = uVar8 - 2;
    *param_2 = pbVar18 + 1;
  }
LAB_14005b5b5:
  uVar8 = *(uint *)(param_3 + 1);
  if (uVar8 < 0x10) {
LAB_14005b8d9:
    if (uVar8 < 3) {
      cVar22 = 'A';
      bVar23 = 1;
      iVar13 = 0;
      goto LAB_14005ba0f;
    }
  }
  else {
    lVar14 = *param_3;
    if (lVar14 != 0) {
      uVar17 = (ulonglong)(uVar8 - 6);
      bVar23 = *(byte *)(lVar14 + uVar17);
      cVar22 = '\0';
      if ((ulonglong)bVar23 == 0) {
        pbVar18 = &DAT_1401052de;
LAB_14005b733:
        if (cVar22 != (&DAT_1400fd2b0)[*pbVar18]) goto LAB_14005b8e6;
      }
      else {
        if ((bVar23 & 0xdf) != 0x41) {
          pcVar15 = &DAT_1400fd2b0 + bVar23;
          pbVar18 = &DAT_1401052de;
LAB_14005b72f:
          cVar22 = *pcVar15;
          goto LAB_14005b733;
        }
        bVar23 = *(byte *)(lVar14 + 1 + uVar17);
        if ((ulonglong)bVar23 == 0) {
          pbVar18 = &DAT_1401052df;
          goto LAB_14005b733;
        }
        if ((bVar23 & 0xdf) != 0x4c) {
          pcVar15 = &DAT_1400fd2b0 + bVar23;
          pbVar18 = &DAT_1401052df;
          goto LAB_14005b72f;
        }
        bVar23 = *(byte *)(lVar14 + 2 + uVar17);
        if ((ulonglong)bVar23 == 0) {
          pbVar18 = &DAT_1401052e0;
          goto LAB_14005b733;
        }
        if ((bVar23 & 0xdf) != 0x57) {
          pcVar15 = &DAT_1400fd2b0 + bVar23;
          pbVar18 = &DAT_1401052e0;
          goto LAB_14005b72f;
        }
        bVar23 = *(byte *)(lVar14 + 3 + uVar17);
        if ((ulonglong)bVar23 == 0) {
          pbVar18 = &DAT_1401052e1;
          goto LAB_14005b733;
        }
        if ((bVar23 & 0xdf) != 0x41) {
          pcVar15 = &DAT_1400fd2b0 + bVar23;
          pbVar18 = &DAT_1401052e1;
          goto LAB_14005b72f;
        }
        bVar23 = *(byte *)(lVar14 + 4 + uVar17);
        if ((ulonglong)bVar23 == 0) {
          pbVar18 = &DAT_1401052e2;
          goto LAB_14005b733;
        }
        if ((bVar23 & 0xdf) != 0x59) {
          pcVar15 = &DAT_1400fd2b0 + bVar23;
          pbVar18 = &DAT_1401052e2;
          goto LAB_14005b72f;
        }
        bVar23 = *(byte *)(lVar14 + 5 + uVar17);
        if ((ulonglong)bVar23 == 0) {
          pbVar18 = &DAT_1401052e3;
          goto LAB_14005b733;
        }
        if ((bVar23 & 0xdf) != 0x53) {
          pcVar15 = &DAT_1400fd2b0 + bVar23;
          pbVar18 = &DAT_1401052e3;
          goto LAB_14005b72f;
        }
      }
      uVar7 = uVar8 - 0xe;
      cVar22 = 'A';
      bVar23 = 1;
      lVar24 = uVar17 - 1;
      do {
        lVar20 = lVar24;
        *(int *)(param_3 + 1) = (int)(lVar20 + 1);
        if (lVar20 + 1 == 0) goto LAB_14005bf77;
        uVar7 = uVar7 - 1;
        lVar24 = lVar20 + -1;
      } while (((&DAT_1400fd560)[*(byte *)(lVar14 + lVar20)] & 1) != 0);
      uVar8 = (uint)(lVar20 + 1U);
      if (lVar20 + 1U < 9) goto LAB_14005b8d9;
      uVar17 = (ulonglong)((int)(lVar20 + -1) - 7);
      bVar16 = *(byte *)(lVar14 + uVar17);
      cVar21 = '\0';
      if ((ulonglong)bVar16 == 0) {
        pcVar15 = "generated";
LAB_14005bf3c:
        if (cVar21 != (&DAT_1400fd2b0)[(byte)*pcVar15]) goto LAB_14005b8e6;
      }
      else {
        if ((bVar16 & 0xdf) != 0x47) {
          pcVar19 = &DAT_1400fd2b0 + bVar16;
          pcVar15 = "generated";
LAB_14005bf38:
          cVar21 = *pcVar19;
          goto LAB_14005bf3c;
        }
        bVar16 = *(byte *)(lVar14 + 1 + uVar17);
        if ((ulonglong)bVar16 == 0) {
          pcVar15 = "enerated";
          goto LAB_14005bf3c;
        }
        if ((bVar16 & 0xdf) != 0x45) {
          pcVar19 = &DAT_1400fd2b0 + bVar16;
          pcVar15 = "enerated";
          goto LAB_14005bf38;
        }
        bVar16 = *(byte *)(lVar14 + 2 + uVar17);
        if ((ulonglong)bVar16 == 0) {
          pcVar15 = "nerated";
          goto LAB_14005bf3c;
        }
        if ((bVar16 & 0xdf) != 0x4e) {
          pcVar19 = &DAT_1400fd2b0 + bVar16;
          pcVar15 = "nerated";
          goto LAB_14005bf38;
        }
        bVar16 = *(byte *)(lVar14 + 3 + uVar17);
        if ((ulonglong)bVar16 == 0) {
          pcVar15 = "erated";
          goto LAB_14005bf3c;
        }
        if ((bVar16 & 0xdf) != 0x45) {
          pcVar19 = &DAT_1400fd2b0 + bVar16;
          pcVar15 = "erated";
          goto LAB_14005bf38;
        }
        bVar16 = *(byte *)(lVar14 + 4 + uVar17);
        if ((ulonglong)bVar16 == 0) {
          pcVar15 = "rated";
          goto LAB_14005bf3c;
        }
        if ((bVar16 & 0xdf) != 0x52) {
          pcVar19 = &DAT_1400fd2b0 + bVar16;
          pcVar15 = "rated";
          goto LAB_14005bf38;
        }
        bVar16 = *(byte *)(lVar14 + 5 + uVar17);
        if ((ulonglong)bVar16 == 0) {
          pcVar15 = "ated";
          goto LAB_14005bf3c;
        }
        if ((bVar16 & 0xdf) != 0x41) {
          pcVar19 = &DAT_1400fd2b0 + bVar16;
          pcVar15 = "ated";
          goto LAB_14005bf38;
        }
        bVar16 = *(byte *)(lVar14 + 6 + uVar17);
        if ((ulonglong)bVar16 == 0) {
          pcVar15 = "ted";
          goto LAB_14005bf3c;
        }
        if ((bVar16 & 0xdf) != 0x54) {
          pcVar19 = &DAT_1400fd2b0 + bVar16;
          pcVar15 = "ted";
          goto LAB_14005bf38;
        }
        bVar16 = *(byte *)(lVar14 + 7 + uVar17);
        if ((ulonglong)bVar16 == 0) {
          pcVar15 = "ed";
          goto LAB_14005bf3c;
        }
        if ((bVar16 & 0xdf) != 0x45) {
          pcVar19 = &DAT_1400fd2b0 + bVar16;
          pcVar15 = "ed";
          goto LAB_14005bf38;
        }
        bVar16 = *(byte *)(lVar14 + 8 + uVar17);
        if ((ulonglong)bVar16 == 0) {
          pcVar15 = "d";
          goto LAB_14005bf3c;
        }
        if ((bVar16 & 0xdf) != 0x44) {
          pcVar19 = &DAT_1400fd2b0 + bVar16;
          pcVar15 = "d";
          goto LAB_14005bf38;
        }
      }
      uVar17 = (ulonglong)uVar7;
      do {
        *(int *)(param_3 + 1) = (int)uVar17;
        if (uVar17 == 0) goto LAB_14005bf77;
        pbVar18 = (byte *)(lVar14 + -1 + uVar17);
        uVar17 = uVar17 - 1;
      } while (((&DAT_1400fd560)[*pbVar18] & 1) != 0);
      uVar8 = (int)uVar17 + 1;
      goto LAB_14005b8d9;
    }
  }
LAB_14005b8e6:
  pbVar18 = (byte *)*param_3;
  if ((char)(&DAT_1400fd560)[*pbVar18] < '\0') {
    uVar17 = 1;
    do {
      if ((char)(&DAT_1400fd560)[pbVar18[uVar17]] < '\0') goto LAB_14005b932;
      uVar17 = uVar17 + 1;
    } while (uVar8 - 1 != uVar17);
    uVar8 = uVar8 - 2;
    *(uint *)(param_3 + 1) = uVar8;
    pbVar18 = pbVar18 + 1;
    *param_3 = (longlong)pbVar18;
  }
LAB_14005b932:
  lVar14 = 0;
  do {
    if ((uVar8 == (byte)(&DAT_1401052ef)[lVar14]) &&
       (puVar4 = (&PTR_DAT_14011cc30)[lVar14], puVar4 != (undefined *)0x0)) {
      lVar24 = 0;
      uVar7 = uVar8 + 1;
      while ((ulonglong)pbVar18[lVar24] != 0) {
        cVar22 = (&DAT_1400fd2b0)[pbVar18[lVar24]];
        cVar21 = (&DAT_1400fd2b0)[(byte)puVar4[lVar24]];
        if (cVar22 != cVar21) goto LAB_14005b95b;
        uVar7 = uVar7 - 1;
        lVar24 = lVar24 + 1;
        if (uVar7 < 2) goto LAB_14005b9bc;
      }
      cVar21 = (&DAT_1400fd2b0)[(byte)puVar4[lVar24]];
      cVar22 = '\0';
LAB_14005b95b:
      if (cVar22 == cVar21) {
LAB_14005b9bc:
        *(undefined4 *)(param_3 + 1) = 0;
        cVar22 = "CADDEBduplicate column name: %s"[lVar14];
        bVar23 = (((uint)lVar14 & 3) == 1) << 2 | 1;
        iVar13 = (uint)lVar14 * 0x10 + 0x10;
        uVar8 = 0;
        goto LAB_14005ba0f;
      }
    }
    lVar14 = lVar14 + 1;
  } while (lVar14 != 6);
  cVar22 = 'A';
  bVar23 = 1;
  iVar13 = 0;
LAB_14005ba0f:
  uVar17 = (((ulonglong)uVar8 + (ulonglong)*(uint *)(param_2 + 1)) - (ulonglong)(uVar8 == 0)) + 2;
  if (lVar3 == 0) {
    pbVar18 = (byte *)FUN_140002c10(uVar17);
  }
  else {
    pbVar18 = (byte *)FUN_14001cfd0(lVar3,uVar17);
  }
  if (pbVar18 == (byte *)0x0) {
    return;
  }
  if ((3 < *(byte *)((longlong)param_1 + 0x10c)) || (*(byte *)((longlong)param_1 + 0x10c) == 2)) {
    if (*param_1 == 0) {
      puVar9 = (undefined8 *)FUN_140002c10(0x20);
    }
    else {
      puVar9 = FUN_14001cfd0(*param_1,0x20);
    }
    if (puVar9 != (undefined8 *)0x0) {
      puVar9[1] = 0;
      puVar9[2] = 0;
      puVar9[3] = 0;
      *puVar9 = pbVar18;
      uVar5 = param_2[1];
      puVar9[1] = *param_2;
      puVar9[2] = uVar5;
      puVar9[3] = param_1[0x31];
      param_1[0x31] = (longlong)puVar9;
    }
  }
  FUN_1400d2d90((undefined8 *)pbVar18,(undefined8 *)*param_2,(ulonglong)*(uint *)(param_2 + 1));
  pbVar18[*(uint *)(param_2 + 1)] = 0;
  bVar16 = *pbVar18;
  uVar17 = (ulonglong)bVar16;
  if ((char)(&DAT_1400fd560)[uVar17] < '\0') {
    bVar6 = 0x5d;
    if (bVar16 != 0x5b) {
      bVar6 = bVar16;
    }
    iVar12 = 1;
    uVar17 = 0;
    do {
      bVar16 = pbVar18[iVar12];
      if (pbVar18[iVar12] == bVar6) {
        if (pbVar18[(longlong)iVar12 + 1] != bVar6) goto LAB_14005bacb;
        iVar12 = iVar12 + 1;
        bVar16 = bVar6;
      }
      pbVar18[uVar17] = bVar16;
      uVar17 = uVar17 + 1;
      iVar12 = iVar12 + 1;
    } while( true );
  }
LAB_14005bad6:
  if ((char)uVar17 == '\0') {
    cVar21 = '\0';
  }
  else {
    cVar21 = '\0';
    pbVar10 = pbVar18;
    do {
      pbVar10 = pbVar10 + 1;
      cVar21 = cVar21 + (&DAT_1400fd2b0)[uVar17];
      uVar17 = (ulonglong)*pbVar10;
    } while (*pbVar10 != 0);
  }
  lVar14 = (longlong)*(short *)(lVar2 + 0x36);
  if (lVar14 < 1) {
    puVar9 = *(undefined8 **)(lVar2 + 8);
  }
  else {
    puVar9 = *(undefined8 **)(lVar2 + 8);
    lVar24 = 0;
    do {
      if (*(char *)((longlong)puVar9 + lVar24 * 0x18 + 0xe) == cVar21) {
        lVar20 = 0;
        do {
          bVar16 = pbVar18[lVar20];
          if (bVar16 == *(byte *)(puVar9[lVar24 * 3] + lVar20)) {
            if ((ulonglong)bVar16 == 0) {
              FUN_1400117e0(param_1);
              goto LAB_14005bb96;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar16] !=
                   (&DAT_1400fd2b0)[*(byte *)(puVar9[lVar24 * 3] + lVar20)]) break;
          lVar20 = lVar20 + 1;
        } while( true );
      }
      lVar24 = lVar24 + 1;
    } while (lVar24 != lVar14);
  }
  uVar17 = lVar14 * 0x18 + 0x18;
  if (puVar9 == (undefined8 *)0x0) {
    puVar9 = FUN_14001cfd0(lVar3,uVar17);
LAB_14005bcfa:
    if (puVar9 == (undefined8 *)0x0) {
LAB_14005bb96:
      if (lVar3 != 0) {
        if (*(longlong *)(lVar3 + 0x300) != 0) {
          FUN_14001cf80(lVar3,(ulonglong)pbVar18);
          return;
        }
        if (pbVar18 < *(byte **)(lVar3 + 0x1f0)) {
          if (*(byte **)(lVar3 + 0x1e0) <= pbVar18) {
            *(undefined8 *)pbVar18 = *(undefined8 *)(lVar3 + 0x1d8);
            *(byte **)(lVar3 + 0x1d8) = pbVar18;
            return;
          }
          if (*(byte **)(lVar3 + 0x1e8) <= pbVar18) {
            *(undefined8 *)pbVar18 = *(undefined8 *)(lVar3 + 0x1c8);
            *(byte **)(lVar3 + 0x1c8) = pbVar18;
            return;
          }
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar13 = (*DAT_14011ca60)(pbVar18);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar13;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x00014005bc8f. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_14011ca50)(pbVar18);
      return;
    }
    lVar14 = (longlong)*(short *)(lVar2 + 0x36);
  }
  else {
    if (*(undefined8 **)(lVar3 + 0x1f0) <= puVar9) {
LAB_14005bcf2:
      puVar9 = FUN_14001d080(lVar3,puVar9,uVar17);
      goto LAB_14005bcfa;
    }
    if (puVar9 < *(undefined8 **)(lVar3 + 0x1e0)) {
      if ((puVar9 < *(undefined8 **)(lVar3 + 0x1e8)) || (*(ushort *)(lVar3 + 0x1a6) < uVar17))
      goto LAB_14005bcf2;
    }
    else if (0x80 < uVar17) goto LAB_14005bcf2;
  }
  *(undefined8 **)(lVar2 + 8) = puVar9;
  puVar1 = puVar9 + lVar14 * 3;
  puVar9[lVar14 * 3 + 1] = 0;
  (puVar9 + lVar14 * 3 + 1)[1] = 0;
  puVar9[lVar14 * 3] = pbVar18;
  *(char *)((longlong)puVar9 + lVar14 * 0x18 + 0xe) = cVar21;
  uVar8 = *(uint *)(param_3 + 1);
  if ((ulonglong)uVar8 == 0) {
    *(char *)((longlong)puVar1 + 0xc) = cVar22;
    *(int *)(puVar1 + 1) = iVar13;
    *(byte *)((longlong)puVar1 + 0xd) = bVar23;
  }
  else {
    uVar7 = FUN_1400d1d60((longlong)pbVar18);
    uVar17 = (ulonglong)(uVar7 & 0x3fffffff);
    pbVar10 = pbVar18 + uVar17 + 1;
    FUN_1400d2d90((undefined8 *)pbVar10,(undefined8 *)*param_3,(ulonglong)uVar8);
    pbVar18[(ulonglong)*(uint *)(param_3 + 1) + 1 + uVar17] = 0;
    bVar23 = pbVar18[uVar17 + 1];
    if ((char)(&DAT_1400fd560)[bVar23] < '\0') {
      bVar16 = 0x5d;
      if (bVar23 != 0x5b) {
        bVar16 = bVar23;
      }
      iVar13 = 1;
      uVar11 = 0;
      do {
        bVar23 = pbVar10[iVar13];
        if (pbVar10[iVar13] == bVar16) {
          if (pbVar18[(longlong)iVar13 + uVar17 + 2] != bVar16) goto LAB_14005bddc;
          iVar13 = iVar13 + 1;
          bVar23 = bVar16;
        }
        pbVar10[uVar11] = bVar23;
        uVar11 = uVar11 + 1;
        iVar13 = iVar13 + 1;
      } while( true );
    }
LAB_14005bde3:
    bVar23 = FUN_140077ab0(pbVar10,(longlong)puVar1);
    *(byte *)((longlong)puVar1 + 0xc) = bVar23;
    *(byte *)((longlong)puVar1 + 0x12) = *(byte *)((longlong)puVar1 + 0x12) | 4;
  }
  *(uint *)(lVar2 + 0x36) =
       CONCAT22((short)((uint)*(undefined4 *)(lVar2 + 0x36) >> 0x10) + 1,
                (short)*(undefined4 *)(lVar2 + 0x36) + 1);
  *(undefined4 *)(param_1 + 0xd) = 0;
  return;
LAB_14005bf77:
  uVar8 = 0;
  iVar13 = 0;
  goto LAB_14005ba0f;
LAB_14005bacb:
  pbVar18[uVar17 & 0xffffffff] = 0;
  uVar17 = (ulonglong)*pbVar18;
  goto LAB_14005bad6;
LAB_14005bddc:
  pbVar10[uVar11 & 0xffffffff] = 0;
  goto LAB_14005bde3;
}

