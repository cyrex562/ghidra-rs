
void FUN_14006ed60(longlong *param_1,undefined8 *param_2,undefined8 *param_3,int param_4,
                  undefined1 param_5,ulonglong *param_6,int *param_7,char *param_8,int param_9,
                  int param_10)

{
  int *piVar1;
  byte bVar2;
  byte bVar3;
  longlong lVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  uint uVar7;
  int iVar8;
  ulonglong uVar9;
  longlong *plVar10;
  byte *pbVar11;
  undefined8 uVar12;
  char *pcVar13;
  ulonglong *puVar14;
  char cVar15;
  ulonglong *puVar16;
  longlong lVar17;
  char *pcVar18;
  longlong *plVar19;
  longlong lVar20;
  ulonglong uVar21;
  undefined8 local_148;
  undefined8 uStack_140;
  undefined8 local_138;
  undefined8 uStack_130;
  undefined8 local_128;
  int *piStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  longlong *local_c0;
  longlong *local_b8;
  code *local_b0;
  code *local_a8;
  code *local_a0;
  undefined4 local_98;
  undefined2 local_94;
  longlong **local_90;
  undefined8 local_88;
  undefined1 local_80;
  undefined8 local_78;
  char *local_70;
  undefined8 *local_68;
  longlong local_60;
  int local_54;
  undefined8 *local_50;
  byte *local_48;
  
  lVar4 = *param_1;
  puVar5 = local_50;
  if (param_9 == 0) {
    if (*(int *)(param_3 + 1) == 0) {
      uVar21 = (ulonglong)*(byte *)(lVar4 + 0xc4);
      puVar6 = param_2;
    }
    else {
      if (*(char *)(lVar4 + 0xc5) != '\0') goto LAB_14006edc7;
      local_50 = param_2;
      uVar9 = FUN_140080e80(lVar4,param_2);
      uVar21 = uVar9 & 0xffffffff;
      puVar6 = param_3;
      puVar5 = local_50;
      if ((int)uVar9 < 0) {
        FUN_1400117e0(param_1);
        puVar6 = local_68;
        puVar5 = local_50;
        goto LAB_14006f0a1;
      }
    }
joined_r0x00014006ee17:
    local_50 = puVar6;
    puVar6 = local_68;
    if ((param_7 != (int *)0x0) && (*(char *)(lVar4 + 99) == '\0')) {
      local_54 = param_4;
      if (((int)uVar21 != 1) && (*(char *)(lVar4 + 0xc5) != '\0')) {
        puVar5 = *(undefined8 **)(param_7 + 4);
        if (puVar5 != (undefined8 *)0x0) {
          if (*(longlong *)(lVar4 + 0x300) == 0) {
            if (puVar5 < *(undefined8 **)(lVar4 + 0x1f0)) {
              if (puVar5 < *(undefined8 **)(lVar4 + 0x1e0)) {
                if (puVar5 < *(undefined8 **)(lVar4 + 0x1e8)) goto LAB_14006eead;
                *puVar5 = *(undefined8 *)(lVar4 + 0x1c8);
                *(undefined8 **)(lVar4 + 0x1c8) = puVar5;
              }
              else {
                *puVar5 = *(undefined8 *)(lVar4 + 0x1d8);
                *(undefined8 **)(lVar4 + 0x1d8) = puVar5;
              }
            }
            else {
LAB_14006eead:
              if (DAT_14011ca28 != 0) {
                iVar8 = (*DAT_14011ca60)(puVar5);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(puVar5);
            }
          }
          else {
            FUN_14001cf80(lVar4,(ulonglong)puVar5);
          }
        }
        param_7[4] = 0;
        param_7[5] = 0;
      }
      if (*(longlong *)(param_7 + 2) == 0) {
        plVar10 = (longlong *)(param_7 + 4);
      }
      else {
        plVar10 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
        lVar17 = -0x100000000;
        do {
          lVar17 = lVar17 + 0x100000000;
          lVar20 = *plVar10;
          plVar10 = plVar10 + 4;
        } while (lVar20 != *(longlong *)(param_7 + 2));
        plVar10 = (longlong *)(*(longlong *)(*param_1 + 0x20) + (lVar17 >> 0x1b));
      }
      lVar17 = FUN_140011020(param_1,0,*(byte **)(param_7 + 6),*plVar10);
      puVar14 = *(ulonglong **)(param_7 + 10);
      if (puVar14 != (ulonglong *)0x0) {
        lVar20 = *param_1;
        if ((lVar20 == 0) || (*(longlong *)(lVar20 + 0x300) == 0)) {
          piVar1 = (int *)((longlong)puVar14 + 0x2c);
          *piVar1 = *piVar1 + -1;
          if (*piVar1 != 0) goto LAB_14006efa6;
        }
        FUN_140054e50(lVar20,puVar14);
      }
LAB_14006efa6:
      *(longlong *)(param_7 + 10) = lVar17;
      puVar6 = local_68;
      if (lVar17 == 0) {
        lVar17 = 0;
LAB_14006f04c:
        cVar15 = *(char *)(lVar4 + 0xc5);
        local_68 = local_50;
      }
      else {
        *(int *)(lVar17 + 0x2c) = *(int *)(lVar17 + 0x2c) + 1;
        if ((*(byte *)(param_7 + 0x12) & 2) == 0) goto LAB_14006f04c;
        plVar10 = *(longlong **)(lVar17 + 0x10);
        if (plVar10 != (longlong *)0x0) {
LAB_14006efe4:
          lVar20 = 0;
          do {
            bVar2 = *(byte *)(*plVar10 + lVar20);
            if (bVar2 == *(byte *)(*(longlong *)(param_7 + 0x1a) + lVar20)) {
              if ((ulonglong)bVar2 == 0) {
                *(longlong **)(param_7 + 0x1c) = plVar10;
                cVar15 = *(char *)(lVar4 + 0xc5);
                local_68 = local_50;
                goto joined_r0x00014006f053;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar2] !=
                     (&DAT_1400fd2b0)[*(byte *)(*(longlong *)(param_7 + 0x1a) + lVar20)])
            goto LAB_14006f015;
            lVar20 = lVar20 + 1;
          } while( true );
        }
LAB_14006f01e:
        lVar17 = 0;
        FUN_1400117e0(param_1);
        *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
        cVar15 = *(char *)(lVar4 + 0xc5);
        puVar6 = local_68;
        local_68 = local_50;
      }
joined_r0x00014006f053:
      if ((((cVar15 == '\0') && (*(int *)(param_3 + 1) == 0)) && (lVar17 != 0)) &&
         (*(longlong *)(lVar17 + 0x60) == *(longlong *)(*(longlong *)(lVar4 + 0x20) + 0x38))) {
        uVar21 = 1;
      }
      puVar5 = local_68;
      if (*(char *)(lVar4 + 99) == '\0') {
        lVar17 = uVar21 * 0x20;
        local_78 = *(undefined8 *)(*(longlong *)(*param_1 + 0x20) + lVar17);
        local_88 = *(undefined8 *)(*(longlong *)(*param_1 + 0x20) + 0x18 + lVar17);
        local_70 = "trigger";
        local_80 = (uint)uVar21 == 1;
        local_b0 = FUN_14008b340;
        local_a8 = FUN_14008b390;
        local_a0 = FUN_14007c620;
        local_98 = 0;
        local_94 = 0;
        local_90 = &local_c0;
        local_c0 = param_1;
        local_b8 = param_1;
        local_50 = local_68;
        if (param_7 != (int *)0x0) {
          local_128 = 0;
          local_d8 = 0;
          uStack_d0 = 0;
          local_e8 = 0;
          uStack_e0 = 0;
          local_f8 = 0;
          uStack_f0 = 0;
          local_108 = 0;
          uStack_100 = 0;
          local_118 = 0;
          uStack_110 = 0;
          local_138 = 0;
          uStack_130 = 0;
          local_148 = 0;
          uStack_140 = 0;
          piStack_120 = param_7;
          uVar7 = FUN_14007c190((longlong *)&local_b8,(longlong)&local_148);
          puVar6 = local_68;
          puVar5 = local_50;
          if (uVar7 != 0) goto LAB_14006f0a1;
        }
        plVar10 = (longlong *)FUN_14008a7b0(param_1,(longlong)param_7);
        if (plVar10 == (longlong *)0x0) {
LAB_14006f1d7:
          pbVar11 = (byte *)0x0;
LAB_14006f1da:
          if (*(char *)(lVar4 + 0xc4) == '\x01') {
            *(byte *)(lVar4 + 200) = *(byte *)(lVar4 + 200) | 1;
          }
          puVar6 = local_68;
          puVar5 = local_50;
          if (pbVar11 == (byte *)0x0) goto LAB_14006f0a1;
        }
        else {
          if (*(char *)((longlong)plVar10 + 0x3f) == '\x01') {
            FUN_1400117e0(param_1);
            goto LAB_14006f1d7;
          }
          local_60 = lVar17;
          pbVar11 = FUN_140062b90(lVar4,local_50);
          if (pbVar11 == (byte *)0x0) {
            puVar14 = (ulonglong *)0x0;
            goto LAB_14006f0a4;
          }
          uVar12 = FUN_1400808a0(param_1,pbVar11,0x1400fdb27,*plVar10);
          if ((int)uVar12 == 0) {
            bVar2 = *(byte *)((longlong)param_1 + 0x10c);
            local_48 = pbVar11;
            if ((bVar2 < 2) &&
               (lVar17 = FUN_14004e290((uint *)(*(longlong *)
                                                 (*(longlong *)(lVar4 + 0x20) + 0x18 + local_60) +
                                               0x38),pbVar11), lVar17 != 0)) {
              if (param_10 == 0) {
                FUN_1400117e0(param_1);
              }
              else {
                FUN_14007ec30(param_1,(uint)uVar21);
              }
LAB_14006f481:
              pbVar11 = local_48;
              goto LAB_14006f48f;
            }
            pbVar11 = (byte *)*plVar10;
            if (pbVar11 != (byte *)0x0) {
              bVar3 = *pbVar11;
              cVar15 = '\0';
              if ((ulonglong)bVar3 == 0) {
                pcVar18 = "sqlite_";
LAB_14006f45c:
                if (cVar15 != (&DAT_1400fd2b0)[(byte)*pcVar18]) goto LAB_14006f510;
              }
              else {
                if ((bVar3 & 0xdf) != 0x53) {
                  pcVar13 = &DAT_1400fd2b0 + bVar3;
                  pcVar18 = "sqlite_";
LAB_14006f459:
                  cVar15 = *pcVar13;
                  goto LAB_14006f45c;
                }
                bVar3 = pbVar11[1];
                if ((ulonglong)bVar3 == 0) {
                  pcVar18 = "qlite_";
                  goto LAB_14006f45c;
                }
                if ((bVar3 & 0xdf) != 0x51) {
                  pcVar13 = &DAT_1400fd2b0 + bVar3;
                  pcVar18 = "qlite_";
                  goto LAB_14006f459;
                }
                bVar3 = pbVar11[2];
                if ((ulonglong)bVar3 == 0) {
                  pcVar18 = "lite_";
                  goto LAB_14006f45c;
                }
                if ((bVar3 & 0xdf) != 0x4c) {
                  pcVar13 = &DAT_1400fd2b0 + bVar3;
                  pcVar18 = "lite_";
                  goto LAB_14006f459;
                }
                bVar3 = pbVar11[3];
                if ((ulonglong)bVar3 == 0) {
                  pcVar18 = "ite_";
                  goto LAB_14006f45c;
                }
                if ((bVar3 & 0xdf) != 0x49) {
                  pcVar13 = &DAT_1400fd2b0 + bVar3;
                  pcVar18 = "ite_";
                  goto LAB_14006f459;
                }
                bVar3 = pbVar11[4];
                if ((ulonglong)bVar3 == 0) {
                  pcVar18 = "te_";
                  goto LAB_14006f45c;
                }
                if ((bVar3 & 0xdf) != 0x54) {
                  pcVar13 = &DAT_1400fd2b0 + bVar3;
                  pcVar18 = "te_";
                  goto LAB_14006f459;
                }
                bVar3 = pbVar11[5];
                if ((ulonglong)bVar3 == 0) {
                  pcVar18 = "e_";
                  goto LAB_14006f45c;
                }
                if ((bVar3 & 0xdf) != 0x45) {
                  pcVar13 = &DAT_1400fd2b0 + bVar3;
                  pcVar18 = "e_";
                  goto LAB_14006f459;
                }
                uVar21 = (ulonglong)pbVar11[6];
                if (uVar21 == 0) {
                  pcVar18 = "_";
                  goto LAB_14006f45c;
                }
                if (uVar21 != 0x5f) {
                  pcVar13 = &DAT_1400fd2b0 + uVar21;
                  pcVar18 = "_";
                  goto LAB_14006f459;
                }
              }
              FUN_1400117e0(param_1);
              goto LAB_14006f481;
            }
LAB_14006f510:
            if (local_54 == 0x41 || *(char *)((longlong)plVar10 + 0x3f) != '\x02') {
              if (local_54 != 0x41 || *(char *)((longlong)plVar10 + 0x3f) == '\x02') {
                if (bVar2 < 2) {
                  if (plVar10[0xc] != 0) {
                    plVar19 = (longlong *)(*(longlong *)(lVar4 + 0x20) + 0x18);
                    do {
                      lVar17 = *plVar19;
                      plVar19 = plVar19 + 4;
                    } while (lVar17 != plVar10[0xc]);
                  }
                  uVar21 = FUN_140080800(param_1);
                  if (((int)uVar21 != 0) || (uVar21 = FUN_140080800(param_1), (int)uVar21 != 0))
                  goto LAB_14006f481;
                }
                puVar14 = FUN_14001cfd0(lVar4,0x48);
                if (puVar14 == (ulonglong *)0x0) goto LAB_14006f481;
                puVar14[7] = 0;
                puVar14[8] = 0;
                puVar14[5] = 0;
                puVar14[6] = 0;
                puVar14[3] = 0;
                puVar14[4] = 0;
                puVar14[1] = 0;
                puVar14[2] = 0;
                *puVar14 = (ulonglong)local_48;
                uVar21 = FUN_14000e260(lVar4,*(undefined8 **)(param_7 + 6));
                puVar14[1] = uVar21;
                puVar14[5] = *(ulonglong *)(*(longlong *)(lVar4 + 0x20) + 0x18 + local_60);
                puVar14[6] = plVar10[0xc];
                *(undefined1 *)(puVar14 + 2) = param_5;
                *(char *)((longlong)puVar14 + 0x11) =
                     '\x02' - ((local_54 - 0x21U & 0xffffffdf) == 0);
                if (*(byte *)((longlong)param_1 + 0x10c) < 2) {
                  if (param_8 == (char *)0x0) {
                    param_8 = (char *)0x0;
                    goto LAB_14006f756;
                  }
                  pcVar18 = FUN_14007fd20(lVar4,param_8,1,(undefined8 *)0x0);
                }
                else {
                  puVar16 = (ulonglong *)param_1[0x31];
                  if (puVar16 != (ulonglong *)0x0) {
                    do {
                      if (*puVar16 == *(ulonglong *)(param_7 + 6)) {
                        *puVar16 = uVar21;
                        break;
                      }
                      puVar16 = (ulonglong *)puVar16[3];
                    } while (puVar16 != (ulonglong *)0x0);
                  }
LAB_14006f756:
                  pcVar18 = param_8;
                  param_8 = (char *)0x0;
                }
                puVar14[3] = (ulonglong)pcVar18;
                puVar14[4] = (ulonglong)param_6;
                param_1[0x29] = (longlong)puVar14;
                param_6 = (ulonglong *)0x0;
                goto LAB_14006f0a4;
              }
              FUN_1400117e0(param_1);
            }
            else {
              FUN_1400117e0(param_1);
            }
            pbVar11 = local_48;
            goto LAB_14006f1da;
          }
        }
LAB_14006f48f:
        if (*(longlong *)(lVar4 + 0x300) == 0) {
          if (pbVar11 < *(byte **)(lVar4 + 0x1f0)) {
            puVar6 = local_68;
            puVar5 = local_50;
            if (pbVar11 < *(byte **)(lVar4 + 0x1e0)) {
              if (pbVar11 < *(byte **)(lVar4 + 0x1e8)) goto LAB_14006f4c8;
              *(undefined8 *)pbVar11 = *(undefined8 *)(lVar4 + 0x1c8);
              *(byte **)(lVar4 + 0x1c8) = pbVar11;
            }
            else {
              *(undefined8 *)pbVar11 = *(undefined8 *)(lVar4 + 0x1d8);
              *(byte **)(lVar4 + 0x1d8) = pbVar11;
            }
          }
          else {
LAB_14006f4c8:
            if (DAT_14011ca28 != 0) {
              iVar8 = (*DAT_14011ca60)(pbVar11);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(pbVar11);
            puVar6 = local_68;
            puVar5 = local_50;
          }
        }
        else {
          FUN_14001cf80(lVar4,(ulonglong)pbVar11);
          puVar6 = local_68;
          puVar5 = local_50;
        }
      }
    }
  }
  else {
    if (*(int *)(param_3 + 1) == 0) {
      uVar21 = 1;
      puVar6 = param_2;
      goto joined_r0x00014006ee17;
    }
LAB_14006edc7:
    FUN_1400117e0(param_1);
    puVar6 = local_68;
    puVar5 = local_50;
  }
LAB_14006f0a1:
  local_50 = puVar5;
  local_68 = puVar6;
  puVar14 = (ulonglong *)0x0;
LAB_14006f0a4:
  FUN_1400504b0(lVar4,param_7);
  FUN_1400509d0(lVar4,param_6);
  if (param_8 != (char *)0x0) {
    FUN_14004fd70(lVar4,param_8);
  }
  if (param_1[0x29] == 0) {
    FUN_140001980(lVar4,puVar14);
  }
  return;
LAB_14006f015:
  plVar10 = (longlong *)plVar10[5];
  if (plVar10 == (longlong *)0x0) goto LAB_14006f01e;
  goto LAB_14006efe4;
}

