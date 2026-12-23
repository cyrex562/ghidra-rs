
void FUN_14005c9f0(ulonglong *param_1,undefined8 *param_2,undefined8 *param_3,int *param_4,
                  uint *param_5,int param_6,longlong param_7,char *param_8,int param_9,int param_10,
                  byte param_11)

{
  ushort *puVar1;
  byte bVar2;
  byte bVar3;
  short sVar4;
  longlong *plVar5;
  undefined8 *puVar6;
  bool bVar7;
  undefined1 uVar8;
  char cVar9;
  ushort uVar10;
  int iVar11;
  uint uVar12;
  undefined4 uVar13;
  ulonglong uVar14;
  longlong *plVar15;
  char *pcVar16;
  byte *pbVar17;
  undefined8 uVar18;
  undefined8 *puVar19;
  longlong *plVar20;
  ulonglong *puVar21;
  undefined1 *puVar22;
  uint uVar23;
  longlong *plVar24;
  byte *pbVar25;
  uint *puVar26;
  ulonglong uVar27;
  uint *puVar28;
  longlong lVar29;
  char *pcVar30;
  uint uVar31;
  byte *pbVar32;
  longlong lVar33;
  longlong local_178;
  undefined8 uStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  int *piStack_150;
  undefined8 local_148;
  undefined8 uStack_140;
  undefined8 local_138;
  undefined8 uStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  ulonglong *local_f8;
  ulonglong *local_f0;
  code *local_e8;
  code *local_e0;
  code *local_d8;
  undefined4 local_d0;
  undefined2 local_cc;
  ulonglong **local_c8;
  undefined8 local_c0;
  undefined1 local_b8;
  undefined8 local_b0;
  char *local_a8;
  undefined8 *local_a0;
  longlong local_98;
  byte *local_90;
  uint *local_88;
  undefined8 *local_80;
  longlong local_78;
  longlong *local_70;
  byte *local_68;
  undefined8 *local_60;
  longlong *local_58;
  int *local_50;
  ulonglong *local_48;
  
  plVar5 = (longlong *)*param_1;
  local_90 = (byte *)0x0;
  if (((*(char *)((longlong)plVar5 + 99) != '\0') || (0 < (int)param_1[6])) ||
     ((param_11 != 2 && (*(char *)((longlong)param_1 + 0x10c) == '\x01')))) {
LAB_14005ca50:
    pbVar17 = (byte *)0x0;
    goto LAB_14005ca53;
  }
  local_80 = param_2;
  local_48 = param_1;
  if (*(char *)((longlong)plVar5 + 0xc5) == '\0') {
    puVar21 = param_1 + 1;
    uVar13 = *(undefined4 *)((longlong)plVar5 + 0x2c);
    lVar29 = *(longlong *)(plVar5[4] + 0x18);
    *(undefined1 *)(plVar5 + 0xc) = *(undefined1 *)(lVar29 + 0x71);
    if (((*(byte *)(lVar29 + 0x72) & 1) == 0) &&
       (uVar31 = FUN_140043ae0(plVar5,0,puVar21,(longlong *)0x0), uVar31 != 0)) {
LAB_14005cc68:
      *(uint *)(local_48 + 3) = uVar31;
      *(int *)(local_48 + 6) = (int)local_48[6] + 1;
      goto LAB_14005ca50;
    }
    local_58 = (longlong *)CONCAT44(local_58._4_4_,uVar13);
    uVar14 = (ulonglong)(int)plVar5[5];
    param_1 = local_48;
    param_2 = local_80;
    local_50 = param_4;
    if (1 < (longlong)uVar14) {
      lVar29 = uVar14 * 0x20 + -8;
      do {
        if ((*(byte *)(*(longlong *)(plVar5[4] + lVar29) + 0x72) & 1) == 0) {
          uVar31 = FUN_140043ae0(plVar5,(ulonglong)((int)uVar14 - 1),puVar21,(longlong *)0x0);
          param_1 = local_48;
          param_2 = local_80;
          if (uVar31 != 0) {
            param_4 = local_50;
            goto LAB_14005cc68;
          }
        }
        lVar29 = lVar29 + -0x20;
        bVar7 = 2 < uVar14;
        uVar14 = uVar14 - 1;
      } while (bVar7);
    }
    if (((ulonglong)local_58 & 1) == 0) {
      *(byte *)((longlong)plVar5 + 0x2c) = *(byte *)((longlong)plVar5 + 0x2c) & 0xfe;
    }
    param_4 = local_50;
    if (*(char *)((longlong)plVar5 + 0x6b) != '\0') {
      *(byte *)((longlong)plVar5 + 0x2c) = *(byte *)((longlong)plVar5 + 0x2c) | 0x10;
    }
  }
  if ((param_5 != (uint *)0x0) && (0 < (longlong)(int)*param_5)) {
    lVar29 = 0;
    do {
      if ((*(byte *)((longlong)param_5 + lVar29 + 0x1c) & 0x20) != 0) goto LAB_14005cd20;
      lVar29 = lVar29 + 0x20;
    } while ((longlong)(int)*param_5 * 0x20 != lVar29);
  }
  if (param_4 == (int *)0x0) {
    plVar15 = (longlong *)param_1[0x27];
    if (plVar15 == (longlong *)0x0) goto LAB_14005ca50;
    if (plVar15[0xc] == 0) {
      uVar31 = 0xffff8000;
      puVar19 = (undefined8 *)0x0;
    }
    else {
      plVar24 = (longlong *)(plVar5[4] + 0x18);
      uVar31 = 0xffffffff;
      puVar19 = (undefined8 *)0x0;
      do {
        uVar31 = uVar31 + 1;
        lVar29 = *plVar24;
        plVar24 = plVar24 + 4;
      } while (lVar29 != plVar15[0xc]);
    }
LAB_14005cefe:
    local_78 = 0;
LAB_14005cf09:
    lVar29 = (longlong)(int)uVar31 * 0x20;
    local_58 = (longlong *)(plVar5[4] + lVar29);
    pbVar17 = (byte *)*plVar15;
    if (pbVar17 != (byte *)0x0) {
      bVar2 = *pbVar17;
      cVar9 = '\0';
      if ((ulonglong)bVar2 == 0) {
        pcVar30 = "sqlite_";
LAB_14005d0ca:
        if (cVar9 != (&DAT_1400fd2b0)[(byte)*pcVar30]) goto LAB_14005d0fa;
      }
      else {
        if ((bVar2 & 0xdf) != 0x53) {
          pcVar16 = &DAT_1400fd2b0 + bVar2;
          pcVar30 = "sqlite_";
LAB_14005d0c7:
          cVar9 = *pcVar16;
          goto LAB_14005d0ca;
        }
        bVar2 = pbVar17[1];
        if ((ulonglong)bVar2 == 0) {
          pcVar30 = "qlite_";
          goto LAB_14005d0ca;
        }
        if ((bVar2 & 0xdf) != 0x51) {
          pcVar16 = &DAT_1400fd2b0 + bVar2;
          pcVar30 = "qlite_";
          goto LAB_14005d0c7;
        }
        bVar2 = pbVar17[2];
        if ((ulonglong)bVar2 == 0) {
          pcVar30 = "lite_";
          goto LAB_14005d0ca;
        }
        if ((bVar2 & 0xdf) != 0x4c) {
          pcVar16 = &DAT_1400fd2b0 + bVar2;
          pcVar30 = "lite_";
          goto LAB_14005d0c7;
        }
        bVar2 = pbVar17[3];
        if ((ulonglong)bVar2 == 0) {
          pcVar30 = "ite_";
          goto LAB_14005d0ca;
        }
        if ((bVar2 & 0xdf) != 0x49) {
          pcVar16 = &DAT_1400fd2b0 + bVar2;
          pcVar30 = "ite_";
          goto LAB_14005d0c7;
        }
        uVar14 = (ulonglong)pbVar17[4];
        if (uVar14 == 0) {
          pcVar30 = "te_";
          goto LAB_14005d0ca;
        }
        param_1 = local_48;
        if ((pbVar17[4] & 0xdf) != 0x54) {
          pcVar30 = "te_";
LAB_14005d0c0:
          pcVar16 = &DAT_1400fd2b0 + uVar14;
          goto LAB_14005d0c7;
        }
        uVar14 = (ulonglong)pbVar17[5];
        if (uVar14 == 0) {
          pcVar30 = "e_";
          goto LAB_14005d0ca;
        }
        if ((pbVar17[5] & 0xdf) != 0x45) {
          pcVar30 = "e_";
          goto LAB_14005d0c0;
        }
        uVar14 = (ulonglong)pbVar17[6];
        if (uVar14 == 0) {
          pcVar30 = "_";
          goto LAB_14005d0ca;
        }
        if (uVar14 != 0x5f) {
          pcVar16 = &DAT_1400fd2b0 + uVar14;
          pcVar30 = "_";
          goto LAB_14005d0c7;
        }
      }
      if ((param_4 != (int *)0x0) && (*(char *)((longlong)plVar5 + 0xc5) == '\0'))
      goto LAB_14005d0f3;
    }
LAB_14005d0fa:
    if ((*(char *)((longlong)plVar15 + 0x3f) == '\x01') ||
       (*(char *)((longlong)plVar15 + 0x3f) == '\x02')) {
      FUN_1400117e0((longlong *)param_1);
      goto LAB_14005d11e;
    }
    local_98 = lVar29;
    local_80 = puVar19;
    if (puVar19 != (undefined8 *)0x0) {
      pbVar17 = FUN_140062b90((longlong)plVar5,puVar19);
      if (pbVar17 == (byte *)0x0) goto LAB_14005d11e;
      uVar18 = FUN_1400808a0((longlong *)local_48,pbVar17,0x140105427,*plVar15);
      if ((int)uVar18 == 0) {
        puVar21 = local_48;
        if (1 < *(byte *)((longlong)local_48 + 0x10c)) goto LAB_14005d351;
        if ((*(char *)((longlong)plVar5 + 0xc5) != '\0') ||
           (lVar29 = FUN_14001a970((longlong)plVar5,pbVar17,0), lVar29 == 0)) {
          lVar29 = FUN_14004f0d0((longlong)plVar5,pbVar17,*local_58);
          if (lVar29 == 0) goto LAB_14005d2d6;
          if (param_10 != 0) {
            FUN_14007ec30((longlong *)local_48,uVar31);
            FUN_140080c30((longlong *)local_48);
            goto LAB_14005d121;
          }
        }
        FUN_1400117e0((longlong *)local_48);
      }
      goto LAB_14005d121;
    }
    for (lVar29 = plVar15[2]; lVar29 != 0; lVar29 = *(longlong *)(lVar29 + 0x28)) {
    }
    pbVar17 = (byte *)FUN_140011980();
    if (pbVar17 == (byte *)0x0) goto LAB_14005d11e;
    if (*(char *)((longlong)local_48 + 0x10c) == '\0') {
LAB_14005d2d6:
      local_50 = param_4;
      uVar14 = FUN_140080800((longlong *)local_48);
      puVar21 = local_48;
      if ((int)uVar14 == 0) {
        uVar14 = FUN_140080800((longlong *)local_48);
        param_4 = local_50;
        if ((int)uVar14 != 0) goto LAB_14005d121;
        goto LAB_14005d351;
      }
LAB_14005d30c:
      param_4 = local_50;
    }
    else {
      pbVar17[7] = pbVar17[7] + 1;
      puVar21 = local_48;
      if (*(byte *)((longlong)local_48 + 0x10c) < 2) goto LAB_14005d2d6;
LAB_14005d351:
      if (param_5 == (uint *)0x0) {
        lVar29 = plVar15[1];
        sVar4 = *(short *)((longlong)plVar15 + 0x36);
        puVar1 = (ushort *)(lVar29 + -6 + (longlong)sVar4 * 0x18);
        *puVar1 = *puVar1 | 8;
        local_178 = *(longlong *)(lVar29 + -0x18 + (longlong)sVar4 * 0x18);
        local_70 = plVar15;
        if (local_178 == 0) {
          uVar12 = 0;
        }
        else {
          uVar12 = FUN_1400d1d60(local_178);
          uVar12 = uVar12 & 0x3fffffff;
        }
        uStack_170 = CONCAT44(uStack_170._4_4_,uVar12);
        pcVar30 = (char *)FUN_140062560((longlong)plVar5,0x3b,&local_178,0);
        param_5 = (uint *)FUN_1400b0080(*local_48,pcVar30);
        plVar15 = local_70;
        if (param_5 != (uint *)0x0) {
          local_60 = (undefined8 *)(longlong)(int)*param_5;
          iVar11 = 0;
          if (param_9 != -1) {
            iVar11 = param_9;
          }
          *(char *)(param_5 + (longlong)local_60 * 8 + -2) = (char)iVar11;
          goto LAB_14005d42a;
        }
        param_5 = (uint *)0x0;
      }
      else {
        if (*(int *)(*puVar21 + 0x90) < (int)*param_5) {
          FUN_1400117e0((longlong *)local_48);
          puVar21 = local_48;
        }
        if ((int)puVar21[6] == 0) {
          local_60 = (undefined8 *)(ulonglong)*param_5;
LAB_14005d42a:
          local_50 = (int *)0x1;
          if (0 < (int)local_60) {
            pbVar25 = (byte *)(((ulonglong)local_60 & 0xffffffff) << 5);
            local_50 = (int *)0x0;
            pbVar32 = (byte *)0x0;
            local_70 = plVar15;
            local_68 = pbVar25;
            do {
              if (**(char **)((longlong)(param_5 + 2) + (longlong)pbVar32) == 'p') {
                lVar29 = *(longlong *)(*(char **)((longlong)(param_5 + 2) + (longlong)pbVar32) + 8);
                if (lVar29 == 0) {
                  iVar11 = 1;
                }
                else {
                  uVar12 = FUN_1400d1d60(lVar29);
                  iVar11 = (uVar12 & 0x3fffffff) + 1;
                  pbVar25 = local_68;
                }
                local_50 = (int *)(ulonglong)(uint)((int)local_50 + iVar11);
              }
              pbVar32 = pbVar32 + 0x20;
            } while (pbVar25 != pbVar32);
            local_50 = (int *)(ulonglong)((int)local_50 + 1);
            plVar15 = local_70;
          }
          uVar12 = FUN_1400d1d60((longlong)pbVar17);
          local_68 = (byte *)(ulonglong)(uVar12 & 0x3fffffff);
          uVar23 = 1;
          if (local_78 != 0) {
            uVar23 = (uint)*(ushort *)(local_78 + 0x5e);
          }
          puVar19 = (undefined8 *)
                    FUN_14008a8e0(plVar5,uVar23 + (int)local_60,
                                  (int)local_50 + (uVar12 & 0x3fffffff));
          pbVar25 = local_90;
          local_60 = puVar19;
          if (*(char *)((longlong)plVar5 + 99) == '\0') {
            local_70 = (longlong *)(ulonglong)param_11;
            *puVar19 = local_90;
            uVar14 = (ulonglong)local_68 & 0xffffffff;
            local_90 = local_90 + uVar14 + 1;
            local_68 = local_90;
            local_50 = param_4;
            FUN_1400d2d90((undefined8 *)pbVar25,(undefined8 *)pbVar17,uVar14 + 1);
            puVar19[3] = plVar15;
            *(char *)((longlong)puVar19 + 0x62) = (char)param_6;
            *(uint *)((longlong)puVar19 + 100) =
                 (int)local_70 + (uint)(param_6 != 0) * 8 |
                 *(uint *)((longlong)puVar19 + 100) & 0xfffffff4;
            puVar19[6] = *(undefined8 *)(plVar5[4] + 0x18 + local_98);
            *(short *)((longlong)puVar19 + 0x5e) = (short)*param_5;
            if (param_8 != (char *)0x0) {
              FUN_140081bf0((longlong *)local_48,plVar15,2,(longlong)param_8,(int *)0x0);
              puVar19[9] = param_8;
            }
            local_70 = (longlong *)CONCAT71(local_70._1_7_,*(undefined1 *)(local_58[3] + 0x70));
            local_88 = param_5;
            if (1 < *(byte *)((longlong)local_48 + 0x10c)) {
              puVar19[10] = param_5;
              local_88 = (uint *)0x0;
            }
            if (*(short *)((longlong)puVar19 + 0x5e) == 0) {
              local_58 = (longlong *)0x0;
            }
            else {
              puVar28 = param_5 + 2;
              local_58 = (longlong *)0x0;
              do {
                pcVar30 = *(char **)puVar28;
                pcVar16 = pcVar30;
                if ((*pcVar30 == 't') ||
                   ((*pcVar30 == 'p' && (pcVar16 = *(char **)(pcVar30 + 0x10), *pcVar16 == 't')))) {
                  *pcVar16 = ';';
                }
                FUN_140081bf0((longlong *)local_48,plVar15,0x20,(longlong)pcVar30,(int *)0x0);
                pbVar25 = local_68;
                if ((int)local_48[6] != 0) {
LAB_14005dc7e:
                  local_90 = local_68;
                  puVar19 = local_60;
LAB_14005dc9d:
                  param_8 = (char *)0x0;
                  param_5 = local_88;
                  param_4 = local_50;
                  goto LAB_14005dd4d;
                }
                puVar26 = puVar28;
                do {
                  pcVar30 = *(char **)puVar26;
                  puVar26 = (uint *)(pcVar30 + 0x10);
                } while ((pcVar30[5] & 0x10U) != 0);
                if (*pcVar30 != -0x5a) {
                  if (plVar15 != (longlong *)local_48[0x27]) {
                    if (puVar19[10] == 0) {
                      puVar19[10] = local_88;
                      local_88 = (uint *)0x0;
                    }
                    *(undefined2 *)(puVar19[1] + (longlong)local_58 * 2) = 0xfffe;
                    *(byte *)((longlong)puVar19 + 100) = *(byte *)((longlong)puVar19 + 100) & 0xf7;
                    pcVar30 = *(char **)puVar28;
                    if (*pcVar30 != 'p') goto LAB_14005d7b3;
                    goto LAB_14005d766;
                  }
                  local_90 = local_68;
                  FUN_1400117e0((longlong *)local_48);
                  goto LAB_14005dc9d;
                }
                uVar12 = (uint)*(short *)(pcVar30 + 0x30);
                if ((int)uVar12 < 0) {
                  uVar12 = (uint)*(short *)((longlong)plVar15 + 0x34);
                }
                else {
                  lVar29 = plVar15[1];
                  if ((*(byte *)(lVar29 + 8 + (ulonglong)uVar12 * 0x18) & 0xf) == 0) {
                    *(byte *)((longlong)puVar19 + 100) = *(byte *)((longlong)puVar19 + 100) & 0xf7;
                    lVar29 = plVar15[1];
                  }
                  if ((*(byte *)(lVar29 + 0x12 + (ulonglong)uVar12 * 0x18) & 0x20) != 0) {
                    *(byte *)((longlong)puVar19 + 0x65) = *(byte *)((longlong)puVar19 + 0x65) | 4;
                  }
                }
                *(short *)(puVar19[1] + (longlong)local_58 * 2) = (short)uVar12;
                pcVar30 = *(char **)puVar28;
                if (*pcVar30 == 'p') {
LAB_14005d766:
                  puVar6 = *(undefined8 **)(pcVar30 + 8);
                  if (puVar6 == (undefined8 *)0x0) {
                    uVar14 = 1;
                  }
                  else {
                    uVar12 = FUN_1400d1d60((longlong)puVar6);
                    uVar14 = (ulonglong)(uVar12 & 0x3fffffff) + 1;
                  }
                  FUN_1400d2d90((undefined8 *)local_68,puVar6,uVar14);
                  pbVar25 = local_68 + uVar14;
                  pcVar30 = (char *)local_68;
                }
                else if ((int)uVar12 < 0) {
LAB_14005d7b3:
                  pcVar30 = (char *)0x0;
                }
                else {
                  pcVar30 = (char *)FUN_14001b460((longlong *)
                                                  ((ulonglong)uVar12 * 0x18 + plVar15[1]));
                }
                if ((byte *)pcVar30 == (byte *)0x0) {
                  pcVar30 = "BINARY";
                }
                if (*(char *)((longlong)plVar5 + 0xc5) == '\0') {
                  lVar29 = FUN_1400749d0(local_48,(byte *)pcVar30);
                  puVar19 = local_60;
                  if (lVar29 == 0) {
                    local_68 = pbVar25;
                    goto LAB_14005dc7e;
                  }
                }
                uVar8 = 0;
                *(char **)(puVar19[8] + (longlong)local_58 * 8) = pcVar30;
                if (3 < (byte)local_70) {
                  uVar8 = (undefined1)puVar28[4];
                }
                *(undefined1 *)(puVar19[7] + (longlong)local_58) = uVar8;
                local_58 = (longlong *)((longlong)local_58 + 1);
                puVar28 = puVar28 + 8;
                local_68 = pbVar25;
              } while (local_58 < (longlong *)(ulonglong)*(ushort *)((longlong)puVar19 + 0x5e));
            }
            puVar19 = local_60;
            lVar29 = local_78;
            param_5 = local_88;
            local_90 = local_68;
            local_70 = plVar15;
            if (local_78 == 0) {
              *(undefined2 *)(local_60[1] + ((ulonglong)local_58 & 0xffffffff) * 2) = 0xffff;
              *(char **)(local_60[8] + ((ulonglong)local_58 & 0xffffffff) * 8) = "BINARY";
            }
            else {
              local_68 = (byte *)CONCAT62(local_68._2_6_,*(short *)(local_78 + 0x5e));
              if (*(short *)(local_78 + 0x5e) != 0) {
                uVar14 = 0;
                do {
                  uVar18 = FUN_140082b90((longlong)puVar19,
                                         (uint)*(ushort *)((longlong)puVar19 + 0x5e),lVar29,
                                         (int)uVar14);
                  if ((int)uVar18 == 0) {
                    uVar27 = (ulonglong)local_58 & 0xffffffff;
                    *(undefined2 *)(puVar19[1] + uVar27 * 2) =
                         *(undefined2 *)(*(longlong *)(lVar29 + 8) + uVar14 * 2);
                    *(undefined8 *)(puVar19[8] + uVar27 * 8) =
                         *(undefined8 *)(*(longlong *)(lVar29 + 0x40) + uVar14 * 8);
                    *(undefined1 *)(puVar19[7] + uVar27) =
                         *(undefined1 *)(*(longlong *)(lVar29 + 0x38) + uVar14);
                    local_58 = (longlong *)(ulonglong)((int)local_58 + 1);
                    uVar10 = *(ushort *)(lVar29 + 0x5e);
                  }
                  else {
                    *(short *)(puVar19 + 0xc) = *(short *)(puVar19 + 0xc) + -1;
                    uVar10 = (ushort)local_68;
                  }
                  uVar14 = uVar14 + 1;
                  local_68 = (byte *)CONCAT62(local_68._2_6_,uVar10);
                } while (uVar14 < uVar10);
              }
            }
            puVar19 = local_60;
            FUN_14004f400((longlong)local_60);
            if (local_48[0x27] == 0) {
              FUN_140081d90((longlong)puVar19);
            }
            FUN_140082c30((longlong)puVar19);
            puVar21 = local_48;
            plVar15 = local_70;
            if ((local_50 != (int *)0x0) &&
               (uVar10 = *(ushort *)(puVar19 + 0xc),
               (int)*(short *)((longlong)local_70 + 0x36) <= (int)(uint)uVar10)) {
              uVar12 = *(uint *)((longlong)puVar19 + 100);
              *(uint *)((longlong)puVar19 + 100) = uVar12 | 0x20;
              if (0 < *(short *)((longlong)local_70 + 0x36)) {
                iVar11 = 0;
                do {
                  if (iVar11 != *(short *)((longlong)local_70 + 0x34)) {
                    if ((ulonglong)uVar10 != 0) {
                      uVar14 = 0;
                      while (*(short *)(puVar19[1] + uVar14 * 2) != (short)iVar11) {
                        uVar14 = uVar14 + 1;
                        if (uVar10 == uVar14) goto LAB_14005da3c;
                      }
                      if (-1 < (short)uVar14) goto LAB_14005da0c;
                    }
LAB_14005da3c:
                    *(uint *)((longlong)puVar19 + 100) = uVar12 & 0xffffffdf;
                    break;
                  }
LAB_14005da0c:
                  iVar11 = iVar11 + 1;
                } while (iVar11 != *(short *)((longlong)local_70 + 0x36));
              }
            }
            if ((local_70 == (longlong *)local_48[0x27]) && (lVar29 = local_70[2], lVar29 != 0)) {
              uVar10 = *(ushort *)((longlong)puVar19 + 0x5e);
              do {
                if (*(ushort *)(lVar29 + 0x5e) == uVar10) {
                  if ((ulonglong)uVar10 != 0) {
                    local_58 = *(longlong **)(lVar29 + 8);
                    local_78 = puVar19[1];
                    uVar14 = 0;
LAB_14005dbab:
                    if (*(short *)((longlong)local_58 + uVar14 * 2) ==
                        *(short *)(local_78 + uVar14 * 2)) {
                      lVar33 = 0;
                      do {
                        bVar2 = *(byte *)(*(longlong *)(*(longlong *)(lVar29 + 0x40) + uVar14 * 8) +
                                         lVar33);
                        bVar3 = *(byte *)(*(longlong *)(puVar19[8] + uVar14 * 8) + lVar33);
                        if (bVar2 == bVar3) {
                          if ((ulonglong)bVar2 == 0) goto code_r0x00014005dbee;
                        }
                        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[bVar3]) {
                          puVar19 = local_60;
                          break;
                        }
                        lVar33 = lVar33 + 1;
                      } while( true );
                    }
                    goto LAB_14005db70;
                  }
                  uVar14 = 0;
LAB_14005db70:
                  if ((uint)uVar14 == (uint)uVar10) {
LAB_14005dca9:
                    cVar9 = *(char *)(lVar29 + 0x62);
                    if (cVar9 != *(char *)((longlong)puVar19 + 0x62)) {
                      if ((cVar9 != '\v') && (*(char *)((longlong)puVar19 + 0x62) != '\v')) {
                        FUN_1400117e0((longlong *)local_48);
                        cVar9 = *(char *)(lVar29 + 0x62);
                      }
                      if (cVar9 == '\v') {
                        *(undefined1 *)(lVar29 + 0x62) = *(undefined1 *)((longlong)local_60 + 0x62);
                      }
                    }
                    if (param_11 == 2) {
                      *(uint *)(lVar29 + 100) = *(uint *)(lVar29 + 100) & 0xfffffffc | 2;
                    }
                    if (*(byte *)((longlong)local_48 + 0x10c) < 2) goto LAB_14005dd3c;
                    local_60[5] = local_48[0x28];
                    local_48[0x28] = (ulonglong)local_60;
                    goto LAB_14005dc6f;
                  }
                }
                lVar29 = *(longlong *)(lVar29 + 0x28);
              } while (lVar29 != 0);
            }
            if (*(byte *)((longlong)local_48 + 0x10c) < 2) {
              if (*(char *)((longlong)plVar5 + 0xc5) != '\0') {
                if (local_50 != (int *)0x0) {
                  lVar29 = plVar5[0x18];
                  *(int *)(local_60 + 0xb) = (int)lVar29;
                  for (puVar19 = *(undefined8 **)(local_60[3] + 0x10); puVar19 != (undefined8 *)0x0;
                      puVar19 = (undefined8 *)puVar19[5]) {
                    if ((puVar19 != local_60) && (*(int *)(puVar19 + 0xb) == (int)lVar29)) {
                      FUN_1400117e0((longlong *)local_48);
                      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",
                                    2.65300971172837e-314,0x1ca75);
                      *(undefined4 *)(puVar21 + 3) = 0xb;
                      goto LAB_14005de48;
                    }
                  }
                }
                lVar29 = FUN_14004e370((uint *)(local_60[6] + 0x20),(byte *)*local_60,
                                       (longlong)local_60);
                if (lVar29 == 0) {
                  *(byte *)((longlong)plVar5 + 0x2c) = *(byte *)((longlong)plVar5 + 0x2c) | 1;
                  goto LAB_14005da6c;
                }
                FUN_14000e210((longlong)plVar5);
LAB_14005dd3c:
                param_8 = (char *)0x0;
                puVar19 = local_60;
                param_4 = local_50;
                goto LAB_14005dd4d;
              }
              if ((local_50 != (int *)0x0) || ((*(uint *)(local_70 + 6) & 0x80) == 0)) {
                iVar11 = (int)local_48[7] + 1;
                *(int *)(local_48 + 7) = iVar11;
                local_58 = (longlong *)FUN_140073ba0((longlong *)local_48);
                if (local_58 != (longlong *)0x0) {
                  FUN_140080d00((longlong *)local_48,1,uVar31);
                  plVar24 = local_58;
                  uVar13 = FUN_140073c50((longlong)local_58,0xb3);
                  *(undefined4 *)(local_60 + 0xb) = uVar13;
                  FUN_140053550((longlong)plVar24,0x91,uVar31,iVar11,2);
                  if (param_7 == 0) {
                    puVar19 = (undefined8 *)0x0;
                  }
                  else {
                    puVar19 = (undefined8 *)FUN_140011980();
                  }
                  FUN_140082750((longlong *)local_48,
                                "INSERT INTO %Q.sqlite_master VALUES(\'index\',%Q,%Q,#%d,%Q);",
                                *(undefined8 *)(plVar5[4] + local_98),*local_60);
                  FUN_140001fc0((longlong)plVar5,puVar19);
                  if (local_50 != (int *)0x0) {
                    FUN_14008a9b0(local_48,local_60,iVar11);
                    FUN_140082990((longlong *)local_48,uVar31);
                    plVar20 = (longlong *)FUN_140011980();
                    plVar24 = local_58;
                    FUN_140082a20(local_58,uVar31,plVar20,0);
                    FUN_1400534d0((longlong)plVar24,0xa4,0,1);
                  }
                  if (*(char *)(*local_58 + 99) == '\0') {
                    iVar11 = (int)local_58[0x13] + -1;
                    if (-1 < *(int *)(local_60 + 0xb)) {
                      iVar11 = *(int *)(local_60 + 0xb);
                    }
                    puVar22 = (undefined1 *)((longlong)iVar11 * 0x18 + local_58[0x12]);
                  }
                  else {
                    puVar22 = &DAT_14011eb68;
                  }
                  *(int *)(puVar22 + 8) = (int)local_58[0x13];
                  goto LAB_14005da6c;
                }
                goto LAB_14005de48;
              }
LAB_14005dc5c:
              local_60[5] = plVar15[2];
              plVar15[2] = (longlong)local_60;
            }
            else {
LAB_14005da6c:
              if ((local_50 == (int *)0x0) || (*(char *)((longlong)plVar5 + 0xc5) != '\0'))
              goto LAB_14005dc5c;
              if (*(byte *)((longlong)local_48 + 0x10c) < 2) {
LAB_14005de48:
                param_8 = (char *)0x0;
                param_4 = local_50;
                goto LAB_14005d50e;
              }
              local_48[0x28] = (ulonglong)local_60;
            }
LAB_14005dc6f:
            param_8 = (char *)0x0;
            goto LAB_14005d30c;
          }
LAB_14005d50e:
          puVar19 = local_60;
          if (local_60 != (undefined8 *)0x0) {
LAB_14005dd4d:
            FUN_14004fb50((longlong)plVar5,puVar19);
          }
        }
      }
    }
  }
  else {
    uVar14 = *param_1;
    if (*(int *)(param_3 + 1) != 0) {
      if (*(char *)(uVar14 + 0xc5) == '\0') {
        uVar14 = FUN_140080e80(uVar14,param_2);
        uVar31 = (uint)uVar14;
        param_1 = local_48;
        param_2 = param_3;
        if (-1 < (int)uVar31) goto LAB_14005cd57;
LAB_14005cd20:
        FUN_1400117e0((longlong *)param_1);
      }
      else {
        FUN_1400117e0((longlong *)param_1);
      }
      goto LAB_14005ca50;
    }
    uVar31 = (uint)*(byte *)(uVar14 + 0xc4);
LAB_14005cd57:
    if (*(char *)((longlong)plVar5 + 0xc5) == '\0') {
      lVar29 = FUN_14008a7b0((longlong *)param_1,(longlong)param_4);
      if ((lVar29 != 0 && *(int *)(param_3 + 1) == 0) &&
         (*(longlong *)(lVar29 + 0x60) == *(longlong *)(plVar5[4] + 0x38))) {
        uVar31 = 1;
      }
      param_1 = local_48;
    }
    local_b0 = *(undefined8 *)(*(longlong *)(*param_1 + 0x20) + (ulonglong)uVar31 * 0x20);
    local_c0 = *(undefined8 *)(*(longlong *)(*param_1 + 0x20) + 0x18 + (ulonglong)uVar31 * 0x20);
    local_a8 = "index";
    local_b8 = uVar31 == 1;
    local_e8 = FUN_14008b340;
    local_e0 = FUN_14008b390;
    local_d8 = FUN_14007c620;
    local_d0 = 0;
    local_cc = 0;
    local_c8 = &local_f8;
    local_158 = 0;
    local_108 = 0;
    uStack_100 = 0;
    local_118 = 0;
    uStack_110 = 0;
    local_128 = 0;
    uStack_120 = 0;
    local_138 = 0;
    uStack_130 = 0;
    local_148 = 0;
    uStack_140 = 0;
    local_168 = 0;
    uStack_160 = 0;
    local_178 = 0;
    uStack_170 = 0;
    piStack_150 = param_4;
    local_f8 = param_1;
    local_f0 = param_1;
    local_a0 = param_2;
    local_80 = param_2;
    FUN_14007c190((longlong *)&local_f0,(longlong)&local_178);
    pbVar17 = (byte *)0x0;
    plVar15 = (longlong *)FUN_1400885f0((longlong *)param_1,0,(longlong *)(param_4 + 2));
    if (plVar15 == (longlong *)0x0) goto LAB_14005ca53;
    param_1 = local_48;
    if ((uVar31 != 1) || (*(longlong *)(plVar5[4] + 0x38) == plVar15[0xc])) {
      puVar19 = local_80;
      if ((*(byte *)(plVar15 + 6) & 0x80) != 0) {
        for (local_78 = plVar15[2]; local_78 != 0; local_78 = *(longlong *)(local_78 + 0x28)) {
          if ((*(uint *)(local_78 + 100) & 3) == 2) goto LAB_14005cf09;
        }
        goto LAB_14005cefe;
      }
      local_78 = 0;
      goto LAB_14005cf09;
    }
LAB_14005d0f3:
    FUN_1400117e0((longlong *)param_1);
LAB_14005d11e:
    pbVar17 = (byte *)0x0;
  }
LAB_14005d121:
  lVar29 = plVar15[2];
  if (lVar29 != 0) {
    if (*(char *)(lVar29 + 0x62) == '\x05') {
      plVar15 = plVar15 + 2;
    }
    else {
      do {
        lVar33 = lVar29;
        lVar29 = *(longlong *)(lVar33 + 0x28);
        if (lVar29 == 0) goto LAB_14005ca53;
      } while (*(char *)(lVar29 + 0x62) != '\x05');
      plVar15 = (longlong *)(lVar33 + 0x28);
    }
    while ((lVar33 = *(longlong *)(lVar29 + 0x28), lVar33 != 0 &&
           (*(char *)(lVar33 + 0x62) != '\x05'))) {
      *plVar15 = lVar33;
      plVar15 = (longlong *)(lVar33 + 0x28);
      *(undefined8 *)(lVar29 + 0x28) = *(undefined8 *)(lVar33 + 0x28);
      *(longlong *)(lVar33 + 0x28) = lVar29;
    }
  }
LAB_14005ca53:
  if (param_8 != (char *)0x0) {
    FUN_14004fd70((longlong)plVar5,param_8);
  }
  if (param_5 != (uint *)0x0) {
    FUN_140055d40((longlong)plVar5,(int *)param_5);
  }
  FUN_1400504b0((longlong)plVar5,param_4);
  if (pbVar17 == (byte *)0x0) {
    return;
  }
  if (plVar5 != (longlong *)0x0) {
    if (plVar5[0x60] != 0) {
      FUN_14001cf80((longlong)plVar5,(ulonglong)pbVar17);
      return;
    }
    if (pbVar17 < (byte *)plVar5[0x3e]) {
      if ((byte *)plVar5[0x3c] <= pbVar17) {
        *(longlong *)pbVar17 = plVar5[0x3b];
        plVar5[0x3b] = (longlong)pbVar17;
        return;
      }
      if ((byte *)plVar5[0x3d] <= pbVar17) {
        *(longlong *)pbVar17 = plVar5[0x39];
        plVar5[0x39] = (longlong)pbVar17;
        return;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar11 = (*DAT_14011ca60)(pbVar17);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pbVar17);
  return;
code_r0x00014005dbee:
  uVar14 = uVar14 + 1;
  puVar19 = local_60;
  if (uVar14 == uVar10) goto LAB_14005dca9;
  goto LAB_14005dbab;
}

