
longlong FUN_140011020(longlong *param_1,uint param_2,byte *param_3,longlong param_4)

{
  int *piVar1;
  byte bVar2;
  longlong *plVar3;
  ulonglong *puVar4;
  bool bVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  longlong lVar9;
  uint *puVar10;
  undefined8 *puVar11;
  char *pcVar12;
  longlong lVar13;
  ulonglong uVar14;
  undefined8 *puVar15;
  longlong lVar16;
  undefined8 *puVar17;
  longlong *plVar18;
  char cVar19;
  byte *pbVar20;
  uint *puVar21;
  undefined8 *local_58;
  undefined8 *local_50;
  longlong local_48;
  
  plVar3 = (longlong *)*param_1;
  uVar7 = *(uint *)((longlong)plVar3 + 0x2c);
  if (((uVar7 & 0x10) == 0) && (*(char *)((longlong)plVar3 + 0xc5) == '\0')) {
    lVar9 = *(longlong *)(plVar3[4] + 0x18);
    *(undefined1 *)(plVar3 + 0xc) = *(undefined1 *)(lVar9 + 0x71);
    if (((*(byte *)(lVar9 + 0x72) & 1) == 0) &&
       (uVar6 = FUN_140043ae0(plVar3,0,(ulonglong *)(param_1 + 1),(longlong *)0x0), uVar6 != 0)) {
LAB_140011165:
      *(uint *)(param_1 + 3) = uVar6;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      return 0;
    }
    local_50 = (undefined8 *)CONCAT44(local_50._4_4_,param_2);
    uVar14 = (ulonglong)(int)plVar3[5];
    local_48 = param_4;
    if (1 < (longlong)uVar14) {
      lVar9 = uVar14 * 0x20 + -8;
      do {
        if (((*(byte *)(*(longlong *)(plVar3[4] + lVar9) + 0x72) & 1) == 0) &&
           (uVar6 = FUN_140043ae0(plVar3,(ulonglong)((int)uVar14 - 1),(ulonglong *)(param_1 + 1),
                                  (longlong *)0x0), uVar6 != 0)) goto LAB_140011165;
        lVar9 = lVar9 + -0x20;
        bVar5 = 2 < uVar14;
        uVar14 = uVar14 - 1;
      } while (bVar5);
    }
    if ((uVar7 & 1) == 0) {
      *(byte *)((longlong)plVar3 + 0x2c) = *(byte *)((longlong)plVar3 + 0x2c) & 0xfe;
    }
    param_4 = local_48;
    param_2 = (uint)local_50;
    if (*(char *)((longlong)plVar3 + 0x6b) != '\0') {
      *(byte *)((longlong)plVar3 + 0x2c) = *(byte *)((longlong)plVar3 + 0x2c) | 0x10;
    }
  }
  lVar9 = FUN_14001a970((longlong)plVar3,param_3,param_4);
  if (lVar9 != 0) {
    if (*(char *)(lVar9 + 0x3f) != '\x01') {
      return lVar9;
    }
    if (*(char *)((longlong)param_1 + 0x25) == '\0') {
      return lVar9;
    }
    goto LAB_1400110a0;
  }
  if ((*(char *)((longlong)param_1 + 0x25) == '\0') && (*(char *)((longlong)plVar3 + 0xc5) == '\0'))
  {
    puVar21 = (uint *)(plVar3 + 0x44);
    if (plVar3[0x46] == 0) {
      puVar10 = (uint *)((longlong)plVar3 + 0x224);
    }
    else {
      bVar2 = *param_3;
      if (bVar2 == 0) {
        uVar7 = 0;
      }
      else {
        uVar7 = 0;
        pbVar20 = param_3;
        do {
          pbVar20 = pbVar20 + 1;
          uVar7 = ((byte)(&DAT_1400fd2b0)[bVar2] + uVar7) * -0x61c8864f;
          bVar2 = *pbVar20;
        } while (bVar2 != 0);
      }
      puVar21 = (uint *)(plVar3[0x46] + ((ulonglong)uVar7 % (ulonglong)*puVar21) * 0x10);
      puVar10 = puVar21;
    }
    uVar7 = *puVar10;
    puVar10 = (uint *)&DAT_14011eb38;
    if (uVar7 != 0) {
      puVar21 = puVar21 + 2;
LAB_140011244:
      puVar21 = *(uint **)puVar21;
      uVar7 = uVar7 - 1;
      lVar9 = 0;
      do {
        bVar2 = *(byte *)(*(longlong *)(puVar21 + 6) + lVar9);
        if (bVar2 == param_3[lVar9]) {
          if ((ulonglong)bVar2 == 0) {
            puVar10 = puVar21;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[param_3[lVar9]]) goto LAB_140011285;
        lVar9 = lVar9 + 1;
      } while( true );
    }
LAB_140011294:
    plVar18 = *(longlong **)(puVar10 + 4);
    if (plVar18 == (longlong *)0x0) {
      if (param_3 == (byte *)0x0) goto LAB_140011093;
      bVar2 = *param_3;
      cVar19 = '\0';
      if ((ulonglong)bVar2 == 0) {
        pbVar20 = &DAT_1401003b7;
LAB_140011799:
        if (cVar19 != (&DAT_1400fd2b0)[*pbVar20]) goto LAB_140011093;
      }
      else {
        if ((bVar2 & 0xdf) != 0x50) {
          pcVar12 = &DAT_1400fd2b0 + bVar2;
          pbVar20 = &DAT_1401003b7;
LAB_140011796:
          cVar19 = *pcVar12;
          goto LAB_140011799;
        }
        bVar2 = param_3[1];
        if ((ulonglong)bVar2 == 0) {
          pbVar20 = &DAT_1401003b8;
          goto LAB_140011799;
        }
        if ((bVar2 & 0xdf) != 0x52) {
          pcVar12 = &DAT_1400fd2b0 + bVar2;
          pbVar20 = &DAT_1401003b8;
          goto LAB_140011796;
        }
        bVar2 = param_3[2];
        if ((ulonglong)bVar2 == 0) {
          pbVar20 = &DAT_1401003b9;
          goto LAB_140011799;
        }
        if ((bVar2 & 0xdf) != 0x41) {
          pcVar12 = &DAT_1400fd2b0 + bVar2;
          pbVar20 = &DAT_1401003b9;
          goto LAB_140011796;
        }
        bVar2 = param_3[3];
        if ((ulonglong)bVar2 == 0) {
          pbVar20 = &DAT_1401003ba;
          goto LAB_140011799;
        }
        if ((bVar2 & 0xdf) != 0x47) {
          pcVar12 = &DAT_1400fd2b0 + bVar2;
          pbVar20 = &DAT_1401003ba;
          goto LAB_140011796;
        }
        bVar2 = param_3[4];
        if ((ulonglong)bVar2 == 0) {
          pbVar20 = &DAT_1401003bb;
          goto LAB_140011799;
        }
        if ((bVar2 & 0xdf) != 0x4d) {
          pcVar12 = &DAT_1400fd2b0 + bVar2;
          pbVar20 = &DAT_1401003bb;
          goto LAB_140011796;
        }
        bVar2 = param_3[5];
        if ((ulonglong)bVar2 == 0) {
          pbVar20 = &DAT_1401003bc;
          goto LAB_140011799;
        }
        if ((bVar2 & 0xdf) != 0x41) {
          pcVar12 = &DAT_1400fd2b0 + bVar2;
          pbVar20 = &DAT_1401003bc;
          goto LAB_140011796;
        }
        uVar14 = (ulonglong)param_3[6];
        if (uVar14 == 0) {
          pbVar20 = &DAT_1401003bd;
          goto LAB_140011799;
        }
        if (uVar14 != 0x5f) {
          pcVar12 = &DAT_1400fd2b0 + uVar14;
          pbVar20 = &DAT_1401003bd;
          goto LAB_140011796;
        }
      }
      plVar18 = FUN_140053d60((longlong)plVar3,param_3);
      if (plVar18 == (longlong *)0x0) goto LAB_140011093;
    }
    lVar9 = *plVar18;
    local_58 = (undefined8 *)0x0;
    if (plVar18[5] != 0) {
      return plVar18[5];
    }
    lVar13 = *param_1;
    if ((*(longlong *)(lVar9 + 8) == 0) || (*(longlong *)(lVar9 + 8) == *(longlong *)(lVar9 + 0x10))
       ) {
      local_48 = lVar13;
      if (lVar13 == 0) {
        puVar11 = (undefined8 *)FUN_140002c10(0x68);
      }
      else {
        puVar11 = FUN_14001cfd0(lVar13,0x68);
      }
      if (puVar11 != (undefined8 *)0x0) {
        puVar11[10] = 0;
        puVar11[0xb] = 0;
        puVar11[8] = 0;
        puVar11[9] = 0;
        puVar11[6] = 0;
        puVar11[7] = 0;
        puVar11[4] = 0;
        puVar11[5] = 0;
        puVar11[2] = 0;
        puVar11[3] = 0;
        *puVar11 = 0;
        puVar11[1] = 0;
        puVar11[0xc] = 0;
        puVar15 = (undefined8 *)plVar18[1];
        if (puVar15 != (undefined8 *)0x0) {
          local_50 = puVar15;
          lVar13 = FUN_1400d1d60((longlong)puVar15);
          uVar14 = lVar13 + 1;
          if (local_48 == 0) {
            puVar15 = (undefined8 *)FUN_140002c10(uVar14);
          }
          else {
            puVar15 = FUN_14001cfd0(local_48,uVar14);
          }
          if (puVar15 != (undefined8 *)0x0) {
            FUN_1400d2d90(puVar15,local_50,uVar14);
            lVar13 = local_48;
            *puVar11 = puVar15;
            plVar18[5] = (longlong)puVar11;
            *(undefined4 *)((longlong)puVar11 + 0x2c) = 1;
            *(undefined1 *)((longlong)puVar11 + 0x3f) = 1;
            puVar11[0xc] = *(undefined8 *)(*(longlong *)(local_48 + 0x20) + 0x18);
            *(undefined2 *)((longlong)puVar11 + 0x34) = 0xffff;
            *(byte *)((longlong)puVar11 + 0x31) = *(byte *)((longlong)puVar11 + 0x31) | 0x80;
            lVar16 = FUN_1400d1d60((longlong)puVar15);
            puVar17 = FUN_14001cfd0(lVar13,lVar16 + 1U);
            if (puVar17 != (undefined8 *)0x0) {
              FUN_1400d2d90(puVar17,puVar15,lVar16 + 1U);
            }
            FUN_140054ab0(param_1,(longlong)puVar11,puVar17);
            puVar17 = (undefined8 *)0x0;
            FUN_140054ab0(param_1,(longlong)puVar11,(undefined8 *)0x0);
            puVar15 = (undefined8 *)*puVar11;
            if (puVar15 != (undefined8 *)0x0) {
              lVar13 = FUN_1400d1d60((longlong)puVar15);
              puVar17 = FUN_14001cfd0(local_48,lVar13 + 1U);
              if (puVar17 == (undefined8 *)0x0) {
                puVar17 = (undefined8 *)0x0;
              }
              else {
                FUN_1400d2d90(puVar17,puVar15,lVar13 + 1U);
              }
            }
            FUN_140054ab0(param_1,(longlong)puVar11,puVar17);
            iVar8 = FUN_140052370(local_48,puVar11,plVar18,*(undefined **)(lVar9 + 0x10),&local_58);
            puVar11 = local_58;
            if (iVar8 == 0) {
              return plVar18[5];
            }
            FUN_1400117e0(param_1);
            if (puVar11 != (undefined8 *)0x0) {
              if (*(longlong *)(local_48 + 0x300) == 0) {
                if (puVar11 < *(undefined8 **)(local_48 + 0x1f0)) {
                  if (puVar11 < *(undefined8 **)(local_48 + 0x1e0)) {
                    if (puVar11 < *(undefined8 **)(local_48 + 0x1e8)) goto LAB_140011698;
                    *puVar11 = *(undefined8 *)(local_48 + 0x1c8);
                    *(undefined8 **)(local_48 + 0x1c8) = puVar11;
                  }
                  else {
                    *puVar11 = *(undefined8 *)(local_48 + 0x1d8);
                    *(undefined8 **)(local_48 + 0x1d8) = puVar11;
                  }
                }
                else {
LAB_140011698:
                  if (DAT_14011ca28 != 0) {
                    iVar8 = (*DAT_14011ca60)(puVar11);
                    DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
                    DAT_14011e7e8 = DAT_14011e7e8 + -1;
                  }
                  (*DAT_14011ca50)(puVar11);
                }
              }
              else {
                FUN_14001cf80(local_48,(ulonglong)puVar11);
              }
            }
            puVar4 = (ulonglong *)plVar18[5];
            if (puVar4 == (ulonglong *)0x0) {
              return 0;
            }
            *(byte *)((longlong)puVar4 + 0x31) = *(byte *)((longlong)puVar4 + 0x31) | 0x40;
            if (*(longlong *)(local_48 + 0x300) == 0) {
              piVar1 = (int *)((longlong)puVar4 + 0x2c);
              *piVar1 = *piVar1 + -1;
              if (*piVar1 != 0) goto LAB_1400116f1;
            }
            FUN_140054e50(local_48,puVar4);
LAB_1400116f1:
            plVar18[5] = 0;
            return 0;
          }
        }
        *puVar11 = 0;
        if (local_48 == 0) {
LAB_1400115b4:
          if (DAT_14011ca28 != 0) {
            iVar8 = (*DAT_14011ca60)(puVar11);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar11);
        }
        else if (*(longlong *)(local_48 + 0x300) == 0) {
          if (*(undefined8 **)(local_48 + 0x1f0) <= puVar11) goto LAB_1400115b4;
          if (puVar11 < *(undefined8 **)(local_48 + 0x1e0)) {
            if (puVar11 < *(undefined8 **)(local_48 + 0x1e8)) goto LAB_1400115b4;
            *puVar11 = *(undefined8 *)(local_48 + 0x1c8);
            *(undefined8 **)(local_48 + 0x1c8) = puVar11;
          }
          else {
            *puVar11 = *(undefined8 *)(local_48 + 0x1d8);
            *(undefined8 **)(local_48 + 0x1d8) = puVar11;
          }
        }
        else {
          FUN_14001cf80(local_48,(ulonglong)puVar11);
        }
      }
    }
  }
LAB_140011093:
  if (1 < param_2) {
    return 0;
  }
  *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
LAB_1400110a0:
  FUN_1400117e0(param_1);
  return 0;
LAB_140011285:
  if (uVar7 == 0) goto LAB_140011294;
  goto LAB_140011244;
}

