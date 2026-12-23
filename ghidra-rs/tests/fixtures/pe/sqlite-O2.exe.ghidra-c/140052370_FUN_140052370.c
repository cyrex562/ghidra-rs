
int FUN_140052370(longlong param_1,undefined8 *param_2,undefined8 *param_3,undefined *param_4,
                 undefined8 *param_5)

{
  byte *pbVar1;
  ushort *puVar2;
  undefined4 uVar3;
  undefined8 *puVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined8 uVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  longlong lVar11;
  longlong *plVar12;
  undefined8 uVar13;
  code *pcVar14;
  uint uVar15;
  char cVar16;
  byte *pbVar17;
  code *pcVar18;
  longlong lVar19;
  longlong *plVar20;
  longlong lVar21;
  ulonglong uVar22;
  code *pcVar23;
  longlong lVar24;
  code *pcVar25;
  byte bVar26;
  code *pcVar27;
  code *pcVar28;
  code *pcVar29;
  byte *pbVar30;
  ulonglong uVar31;
  byte *pbVar32;
  longlong *local_88;
  undefined8 *local_80;
  undefined8 local_78;
  int local_70;
  undefined8 local_68;
  longlong local_60;
  code *local_58;
  longlong local_50;
  undefined8 *local_48;
  
  uVar3 = *(undefined4 *)(param_2 + 8);
  local_60 = 0;
  uVar13 = param_2[9];
  for (lVar11 = *(longlong *)(param_1 + 0x238); lVar11 != 0; lVar11 = *(longlong *)(lVar11 + 0x10))
  {
    if (*(undefined8 **)(lVar11 + 8) == param_2) {
      uVar13 = FUN_140011980();
      *param_5 = uVar13;
      return 6;
    }
  }
  puVar4 = (undefined8 *)*param_2;
  iVar9 = 7;
  if (puVar4 == (undefined8 *)0x0) {
    return 7;
  }
  local_58 = (code *)param_4;
  local_50 = param_1;
  lVar11 = FUN_1400d1d60((longlong)puVar4);
  uVar31 = lVar11 + 1;
  if (local_50 == 0) {
    local_48 = (undefined8 *)FUN_140002c10(uVar31);
  }
  else {
    local_48 = FUN_14001cfd0(local_50,uVar31);
  }
  if (local_48 == (undefined8 *)0x0) {
    return 7;
  }
  FUN_1400d2d90(local_48,puVar4,uVar31);
  plVar12 = (longlong *)FUN_140002c10(0x30);
  if (plVar12 == (longlong *)0x0) {
    if ((*(char *)(local_50 + 99) == '\0') && (*(char *)(local_50 + 100) == '\0')) {
      *(undefined1 *)(local_50 + 99) = 1;
      if (0 < *(int *)(local_50 + 0xe4)) {
        *(undefined4 *)(local_50 + 0x198) = 1;
      }
      *(int *)(local_50 + 0x1a0) = *(int *)(local_50 + 0x1a0) + 1;
      *(undefined2 *)(local_50 + 0x1a4) = 0;
      if (*(longlong *)(local_50 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(local_50 + 0x160) + 0x18) = 7;
      }
    }
    if (*(longlong *)(local_50 + 0x300) != 0) {
      FUN_14001cf80(local_50,(ulonglong)local_48);
      return 7;
    }
    if (local_48 < *(undefined8 **)(local_50 + 0x1f0)) {
      lVar11 = local_50;
      if (*(undefined8 **)(local_50 + 0x1e0) <= local_48) goto LAB_140052bf5;
      if (*(undefined8 **)(local_50 + 0x1e8) <= local_48) goto LAB_140052c21;
    }
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(local_48);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    goto LAB_140052ba4;
  }
  plVar12[2] = 0;
  plVar12[3] = 0;
  plVar12[4] = 0;
  plVar12[5] = 0;
  *plVar12 = local_50;
  plVar12[1] = (longlong)param_3;
  *(undefined1 *)((longlong)plVar12 + 0x1d) = 1;
  if (param_2[0xc] == 0) {
    lVar11 = -0x8000;
  }
  else {
    plVar20 = (longlong *)(*(longlong *)(local_50 + 0x20) + 0x18);
    lVar11 = -0x100000000;
    do {
      lVar11 = lVar11 + 0x100000000;
      lVar19 = *plVar20;
      plVar20 = plVar20 + 4;
    } while (lVar19 != param_2[0xc]);
    lVar11 = lVar11 >> 0x20;
  }
  *(undefined8 *)(param_2[9] + 8) = *(undefined8 *)(*(longlong *)(local_50 + 0x20) + lVar11 * 0x20);
  local_78 = *(undefined8 *)(local_50 + 0x238);
  local_70 = 0;
  *(longlong ***)(local_50 + 0x238) = &local_88;
  local_88 = plVar12;
  local_80 = param_2;
  iVar8 = (*local_58)(local_50,param_3[3],uVar3,uVar13,plVar12 + 2,&local_60);
  lVar11 = local_50;
  *(undefined8 *)(local_50 + 0x238) = local_78;
  if (iVar8 == 0) {
    puVar4 = (undefined8 *)plVar12[2];
    iVar8 = 0;
    if (puVar4 == (undefined8 *)0x0) goto LAB_140052adb;
    *puVar4 = 0;
    puVar4[1] = 0;
    puVar4[2] = 0;
    *(undefined8 *)plVar12[2] = *param_3;
    *(int *)(param_3 + 2) = *(int *)(param_3 + 2) + 1;
    *(undefined4 *)(plVar12 + 3) = 1;
    if (local_70 == 0) {
      uVar13 = FUN_140011980();
      *param_5 = uVar13;
      FUN_140030100(plVar12);
      iVar8 = 1;
      lVar11 = local_50;
      goto LAB_140052adb;
    }
    plVar12[5] = param_2[10];
    param_2[10] = plVar12;
    local_58 = (code *)CONCAT62(local_58._2_6_,*(short *)((longlong)param_2 + 0x36));
    iVar8 = 0;
    if (*(short *)((longlong)param_2 + 0x36) < 1) goto LAB_140052adf;
    lVar11 = param_2[1];
    lVar19 = 0;
    local_68 = 0;
    do {
      plVar12 = (longlong *)(lVar11 + lVar19 * 0x18);
      if ((*(byte *)(lVar11 + 0x12 + lVar19 * 0x18) & 4) == 0) {
        pbVar30 = &DAT_1400fd294;
        uVar10 = *(uint *)(plVar12 + 1) >> 4 & 0xf;
        if ((uVar10 == 0) ||
           (pbVar30 = *(byte **)(&DAT_14011cc28 + (ulonglong)uVar10 * 8), pbVar30 != (byte *)0x0))
        goto LAB_140052733;
LAB_1400526c0:
        *(uint *)(param_2 + 6) = *(uint *)(param_2 + 6) | (uint)(ushort)local_68;
      }
      else {
        lVar21 = *plVar12;
        lVar24 = FUN_1400d1d60(lVar21);
        pbVar30 = (byte *)(lVar21 + lVar24 + 1);
LAB_140052733:
        uVar10 = FUN_1400d1d60((longlong)pbVar30);
        uVar15 = uVar10 & 0x3fffffff;
        if (uVar15 == 0) goto LAB_1400526c0;
        pcVar14 = (code *)(ulonglong)(uVar10 & 0x3fffffff);
        cVar16 = 'h';
        pbVar17 = pbVar30;
        if ((*pbVar30 & 0xdf) != 0x48) {
LAB_1400527e0:
          if (cVar16 == (&DAT_1400fd2b0)[*pbVar17]) goto LAB_1400527ee;
LAB_140052803:
          if (uVar15 != 1) {
            pbVar17 = pbVar30 + 6;
            lVar21 = 1;
            lVar24 = 0;
            do {
              pbVar32 = pbVar30 + lVar21;
              cVar16 = 'h';
              if ((pbVar17[-5] & 0xdf) == 0x48) {
                if ((pbVar17[-4] & 0xdf) != 0x49) {
                  pbVar32 = pbVar32 + 1;
                  cVar16 = 'i';
                  goto LAB_1400528e0;
                }
                cVar16 = 'd';
                if ((pbVar17[-3] & 0xdf) != 0x44) {
                  pbVar32 = pbVar32 + 2;
                  goto LAB_1400528e0;
                }
                if ((pbVar17[-2] & 0xdf) != 0x44) {
                  pbVar32 = pbVar32 + 3;
                  goto LAB_1400528e0;
                }
                if ((pbVar17[-1] & 0xdf) != 0x45) {
                  pbVar32 = pbVar32 + 4;
                  cVar16 = 'e';
                  goto LAB_1400528e0;
                }
                cVar16 = 'n';
                pbVar32 = pbVar17;
                if ((*pbVar17 & 0xdf) != 0x4e) goto LAB_1400528e0;
LAB_1400528f2:
                if ((pbVar17[-6] == 0x20) && (bVar26 = pbVar17[1], (bVar26 & 0xdf) == 0)) {
                  uVar31 = 1 - lVar24;
                  pbVar17 = pbVar30 + uVar31;
                  goto LAB_14005291a;
                }
              }
              else {
LAB_1400528e0:
                if (cVar16 == (&DAT_1400fd2b0)[*pbVar32]) goto LAB_1400528f2;
              }
              lVar21 = lVar21 + 1;
              lVar24 = lVar24 + -1;
              pbVar17 = pbVar17 + 1;
            } while (1 - (longlong)pcVar14 != lVar24);
          }
          goto LAB_1400526c0;
        }
        if ((pbVar30[1] & 0xdf) != 0x49) {
          pbVar17 = pbVar30 + 1;
          cVar16 = 'i';
          goto LAB_1400527e0;
        }
        cVar16 = 'd';
        if ((pbVar30[2] & 0xdf) != 0x44) {
          pbVar17 = pbVar30 + 2;
          goto LAB_1400527e0;
        }
        if ((pbVar30[3] & 0xdf) != 0x44) {
          pbVar17 = pbVar30 + 3;
          goto LAB_1400527e0;
        }
        if ((pbVar30[4] & 0xdf) != 0x45) {
          pbVar17 = pbVar30 + 4;
          cVar16 = 'e';
          goto LAB_1400527e0;
        }
        if ((pbVar30[5] & 0xdf) != 0x4e) {
          pbVar17 = pbVar30 + 5;
          cVar16 = 'n';
          goto LAB_1400527e0;
        }
LAB_1400527ee:
        bVar26 = pbVar30[6];
        uVar31 = 0;
        pbVar17 = pbVar30;
        if ((bVar26 & 0xdf) != 0) goto LAB_140052803;
LAB_14005291a:
        uVar10 = 7 - (bVar26 == 0);
        uVar22 = (ulonglong)uVar10;
        if ((int)uVar31 + uVar10 <= uVar15) {
          pcVar25 = (code *)(uVar31 & 0xffffffff);
          pcVar23 = pcVar25 + uVar22;
          pcVar27 = pcVar14 + (1 - (longlong)pcVar23);
          if (pcVar27 < (code *)0x4) {
LAB_14005294f:
            pcVar28 = pcVar25;
          }
          else {
            if (pcVar27 < (code *)0x20) {
              pcVar18 = (code *)0x0;
            }
            else {
              pcVar18 = (code *)((ulonglong)pcVar27 & 0xffffffffffffffe0);
              pbVar32 = pbVar30 + (longlong)pcVar25 + 0x10;
              pcVar28 = pcVar18;
              do {
                pbVar1 = pbVar32 + (uVar22 - 0x10);
                uVar3 = *(undefined4 *)(pbVar1 + 4);
                uVar5 = *(undefined4 *)(pbVar1 + 8);
                uVar6 = *(undefined4 *)(pbVar1 + 0xc);
                uVar13 = *(undefined8 *)(pbVar32 + uVar22);
                uVar7 = *(undefined8 *)(pbVar32 + uVar22 + 8);
                *(undefined4 *)(pbVar32 + -0x10) = *(undefined4 *)pbVar1;
                *(undefined4 *)(pbVar32 + -0xc) = uVar3;
                *(undefined4 *)(pbVar32 + -8) = uVar5;
                *(undefined4 *)(pbVar32 + -4) = uVar6;
                *(undefined8 *)pbVar32 = uVar13;
                *(undefined8 *)(pbVar32 + 8) = uVar7;
                pbVar32 = pbVar32 + 0x20;
                pcVar28 = pcVar28 + -0x20;
              } while (pcVar28 != (code *)0x0);
              if (pcVar27 == pcVar18) goto LAB_140052a1a;
              if (((ulonglong)pcVar27 & 0x1c) == 0) {
                pcVar25 = pcVar25 + (longlong)pcVar18;
                pcVar23 = pcVar23 + (longlong)pcVar18;
                goto LAB_14005294f;
              }
            }
            pcVar29 = (code *)((ulonglong)pcVar27 & 0xfffffffffffffffc);
            pcVar28 = pcVar25 + (longlong)pcVar29;
            pcVar23 = pcVar23 + (longlong)pcVar29;
            pcVar25 = pcVar25 + (longlong)pcVar18 + (longlong)pbVar30;
            lVar11 = (longlong)pcVar18 - (longlong)pcVar29;
            do {
              *(undefined4 *)pcVar25 = *(undefined4 *)(pcVar25 + uVar22);
              pcVar25 = pcVar25 + 4;
              lVar11 = lVar11 + 4;
            } while (lVar11 != 0);
            local_58 = pcVar28;
            if (pcVar27 == pcVar29) goto LAB_140052a1a;
          }
          lVar11 = 0;
          do {
            (pbVar30 + (longlong)pcVar28)[lVar11] = (byte)(pcVar23 + (longlong)pbVar30)[lVar11];
            lVar21 = lVar11 + uVar22;
            lVar11 = lVar11 + 1;
          } while (pcVar28 + lVar21 + 1 <= pcVar14);
        }
LAB_140052a1a:
        if (((int)uVar31 != 0) && (*pbVar17 == 0)) {
          pbVar17[-1] = 0;
        }
        lVar11 = param_2[1];
        puVar2 = (ushort *)(lVar11 + 0x12 + lVar19 * 0x18);
        *puVar2 = *puVar2 | 2;
        *(byte *)(param_2 + 6) = *(byte *)(param_2 + 6) | 2;
        local_58 = (code *)CONCAT62(local_58._2_6_,*(undefined2 *)((longlong)param_2 + 0x36));
        local_68 = 0x400;
      }
      lVar19 = lVar19 + 1;
    } while (lVar19 < (short)local_58);
    iVar9 = 0;
    lVar11 = local_50;
    iVar8 = 0;
    if (local_50 != 0) goto LAB_140052adf;
  }
  else {
    if (((iVar8 == 7) && (*(char *)(local_50 + 99) == '\0')) && (*(char *)(local_50 + 100) == '\0'))
    {
      *(undefined1 *)(local_50 + 99) = 1;
      if (0 < *(int *)(local_50 + 0xe4)) {
        *(undefined4 *)(local_50 + 0x198) = 1;
      }
      *(int *)(local_50 + 0x1a0) = *(int *)(local_50 + 0x1a0) + 1;
      *(undefined2 *)(local_50 + 0x1a4) = 0;
      if (*(longlong *)(local_50 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(local_50 + 0x160) + 0x18) = 7;
      }
    }
    if (local_60 == 0) {
      uVar13 = FUN_140011980();
      *param_5 = uVar13;
    }
    else {
      uVar13 = FUN_140011980();
      lVar19 = local_60;
      *param_5 = uVar13;
      if (local_60 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar9 = (*DAT_14011ca60)(local_60);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar19);
        lVar11 = local_50;
      }
    }
    if (*(longlong *)(lVar11 + 0x300) == 0) {
      if (plVar12 < *(longlong **)(lVar11 + 0x1f0)) {
        if (plVar12 < *(longlong **)(lVar11 + 0x1e0)) {
          if (plVar12 < *(longlong **)(lVar11 + 0x1e8)) goto LAB_140052aab;
          *plVar12 = *(longlong *)(lVar11 + 0x1c8);
          *(longlong **)(lVar11 + 0x1c8) = plVar12;
        }
        else {
          *plVar12 = *(longlong *)(lVar11 + 0x1d8);
          *(longlong **)(lVar11 + 0x1d8) = plVar12;
        }
        goto LAB_140052adb;
      }
LAB_140052aab:
      if (DAT_14011ca28 != 0) {
        iVar9 = (*DAT_14011ca60)(plVar12);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar9;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(plVar12);
    }
    else {
      FUN_14001cf80(lVar11,(ulonglong)plVar12);
    }
    lVar11 = local_50;
LAB_140052adb:
LAB_140052adf:
    iVar9 = iVar8;
    if (*(longlong *)(lVar11 + 0x300) != 0) {
      FUN_14001cf80(lVar11,(ulonglong)local_48);
      return iVar9;
    }
    if (local_48 < *(undefined8 **)(lVar11 + 0x1f0)) {
      if (*(undefined8 **)(lVar11 + 0x1e0) <= local_48) {
LAB_140052bf5:
        *local_48 = *(undefined8 *)(lVar11 + 0x1d8);
        *(undefined8 **)(lVar11 + 0x1d8) = local_48;
        return iVar9;
      }
      if (*(undefined8 **)(lVar11 + 0x1e8) <= local_48) {
LAB_140052c21:
        *local_48 = *(undefined8 *)(lVar11 + 0x1c8);
        *(undefined8 **)(lVar11 + 0x1c8) = local_48;
        return iVar9;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar8 = (*DAT_14011ca60)(local_48);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
LAB_140052ba4:
  (*DAT_14011ca50)(local_48);
  return iVar9;
}

