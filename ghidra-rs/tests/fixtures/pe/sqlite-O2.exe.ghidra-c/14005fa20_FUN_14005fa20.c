
ulonglong FUN_14005fa20(undefined **param_1,byte *param_2,byte *param_3,ulonglong param_4)

{
  undefined *puVar1;
  undefined *puVar2;
  uint *puVar3;
  int *piVar4;
  byte bVar5;
  undefined2 uVar6;
  undefined4 uVar7;
  uint uVar8;
  undefined8 *puVar9;
  longlong lVar10;
  undefined6 extraout_var;
  undefined8 uVar11;
  longlong *plVar12;
  undefined2 *puVar13;
  undefined2 *puVar14;
  uint *puVar15;
  undefined4 extraout_var_00;
  int iVar16;
  undefined1 *puVar17;
  uint *puVar18;
  longlong *plVar19;
  ulonglong uVar20;
  uint uVar21;
  ulonglong uVar22;
  char *pcVar23;
  longlong lVar24;
  short *psVar25;
  longlong lVar26;
  int iVar27;
  ulonglong uVar28;
  uint uVar29;
  int *piVar30;
  uint *puVar31;
  uint uVar32;
  ushort uVar33;
  undefined **local_1a8;
  code *local_1a0;
  code *local_198;
  code *pcStack_190;
  ulonglong local_188;
  byte *local_180;
  uint *local_178;
  undefined8 uStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  ulonglong local_158;
  undefined8 uStack_150;
  undefined8 local_140;
  undefined4 local_138;
  uint uStack_134;
  undefined4 local_130;
  undefined4 uStack_12c;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  uint local_108;
  int local_104;
  int *local_100;
  longlong *local_f8;
  byte *local_f0;
  ulonglong local_e8;
  longlong *local_e0;
  byte local_d4;
  byte local_d3;
  int local_d0;
  int local_cc;
  uint local_c8;
  int local_c4;
  uint local_c0;
  int local_bc;
  int local_b8;
  uint local_b4;
  ulonglong local_b0;
  int local_a4;
  byte *local_a0;
  ulonglong local_98;
  int *local_90;
  uint local_84;
  ulonglong local_80;
  uint *local_78;
  uint local_6c;
  uint *local_68;
  uint *local_60;
  longlong *local_58;
  uint *local_50;
  int *local_48;
  
  local_100 = (int *)0x0;
  puVar1 = *param_1;
  local_58 = (longlong *)param_1[2];
  if (local_58 == (longlong *)0x0) {
    if ((param_1[0x14] == (undefined *)0x0) && ((puVar1[0x5c] & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    local_58 = FUN_1400119b0((longlong *)param_1);
  }
  uVar28 = 1;
  if (param_2 == (byte *)0x0) {
    return 1;
  }
  if (puVar1[99] != '\0') {
    return 1;
  }
  if (*(int *)(param_1 + 6) != 0) {
    return 1;
  }
  puVar2 = *param_1;
  if (((*(code **)(puVar2 + 0x1f8) != (code *)0x0) && (puVar2[0xc5] == '\0')) &&
     (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
    param_4 = 0;
    uVar8 = (**(code **)(puVar2 + 0x1f8))(*(undefined8 *)(puVar2 + 0x200),0x15,0,0,0,param_1[0x2a]);
    if (uVar8 == 1) {
      uVar7 = 0x17;
LAB_14005fc02:
      FUN_1400117e0((longlong *)param_1);
      *(undefined4 *)(param_1 + 3) = uVar7;
      return 1;
    }
    if ((uVar8 & 0xfffffffd) != 0) {
      uVar7 = 1;
      goto LAB_14005fc02;
    }
    if (uVar8 != 0) {
      return 1;
    }
  }
  if (*param_3 < 7) {
    piVar30 = *(int **)(param_2 + 0x48);
    if (piVar30 != (int *)0x0) {
      if (*param_1 == (undefined *)0x0) {
        puVar9 = (undefined8 *)FUN_140002c10(0x18);
      }
      else {
        puVar9 = FUN_14001cfd0((longlong)*param_1,0x18);
      }
      if (puVar9 == (undefined8 *)0x0) {
        FUN_140055d40((longlong)*param_1,piVar30);
      }
      else {
        *puVar9 = param_1[0x30];
        param_1[0x30] = (undefined *)puVar9;
        puVar9[1] = piVar30;
        puVar9[2] = FUN_140015b30;
      }
      param_2[0x48] = 0;
      param_2[0x49] = 0;
      param_2[0x4a] = 0;
      param_2[0x4b] = 0;
      param_2[0x4c] = 0;
      param_2[0x4d] = 0;
      param_2[0x4e] = 0;
      param_2[0x4f] = 0;
    }
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xffbffffe | 0x400000;
  }
  FUN_140086490((longlong *)param_1,(longlong)param_2,0);
  if ((*(int *)(param_1 + 6) == 0) && (puVar1[99] == '\0')) {
    local_a0 = param_3;
    if ((*(uint *)(param_2 + 4) & 0x800000) != 0) {
      local_48 = *(int **)(param_2 + 0x28);
      if (1 < (longlong)*local_48) {
        local_68 = (uint *)(local_48 + 2);
        param_4 = *(ulonglong *)(local_48 + 10);
        lVar26 = 1;
        do {
          if (param_4 == *(ulonglong *)(local_48 + lVar26 * 0x1c + 10)) {
            lVar10 = *(longlong *)(local_68 + lVar26 * 0x1c + 6);
            if (*(longlong *)(local_48 + 8) == 0) {
              if (lVar10 == 0) {
LAB_14005fc7f:
                FUN_1400117e0((longlong *)param_1);
                goto LAB_14005fcbf;
              }
            }
            else if (lVar10 != 0) {
              lVar24 = 0;
              do {
                bVar5 = *(byte *)(*(longlong *)(local_48 + 8) + lVar24);
                if (bVar5 == *(byte *)(lVar10 + lVar24)) {
                  if ((ulonglong)bVar5 == 0) goto LAB_14005fc7f;
                }
                else if ((&DAT_1400fd2b0)[bVar5] != (&DAT_1400fd2b0)[*(byte *)(lVar10 + lVar24)])
                break;
                lVar24 = lVar24 + 1;
              } while( true );
            }
          }
          lVar26 = lVar26 + 1;
        } while (lVar26 != *local_48);
      }
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xff7fffff;
    }
    if (*param_3 == 9) {
      FUN_14008cd90((longlong *)param_1,(longlong)param_2);
    }
    iVar16 = FUN_14008d080((ulonglong *)param_1,(longlong)param_2);
    if (iVar16 == 0) {
      local_158 = 0;
      uStack_150 = 0;
      local_168 = 0;
      uStack_160 = 0;
      local_178 = (uint *)0x0;
      uStack_170 = 0;
      if (*(longlong *)(param_2 + 0x50) == 0) {
        local_6c = *(uint *)(param_2 + 4) >> 3 & 1;
        local_50 = *(uint **)(param_2 + 0x48);
        iVar16 = 0;
        puVar18 = *(uint **)(param_2 + 0x28);
        do {
          if ((int)*puVar18 <= iVar16) {
            local_178 = local_50;
            if (((*(char **)(param_2 + 0x30) != (char *)0x0) && (**(char **)(param_2 + 0x30) == ',')
                ) && ((puVar1[0x5d] & 0x80) == 0)) {
              FUN_140090dd0((longlong *)param_1,(longlong)param_2);
            }
            local_68 = puVar18;
            if ((int)*puVar18 < 1) goto LAB_14006042e;
            piVar30 = (int *)0x0;
            puVar15 = puVar18;
            goto LAB_14005ff71;
          }
          lVar10 = (longlong)iVar16;
          lVar26 = *(longlong *)(puVar18 + lVar10 * 0x1c + 0xc);
          puVar15 = puVar18;
          piVar30 = *(int **)(puVar18 + lVar10 * 0x1c + 10);
          if ((puVar18[lVar10 * 0x1c + 0x11] & 8) != 0) {
            local_68 = puVar18;
            local_48 = *(int **)(puVar18 + lVar10 * 0x1c + 10);
            uVar6 = FUN_14007ce40(*(char **)(param_2 + 0x30),puVar18[lVar10 * 0x1c + 0x13]);
            puVar15 = local_68;
            piVar30 = local_48;
            if (((int)CONCAT62(extraout_var,uVar6) != 0) && ((puVar1[0x5d] & 0x20) == 0)) {
              *(byte *)(puVar18 + lVar10 * 0x1c + 0x11) = (byte)puVar18[lVar10 * 0x1c + 0x11] & 0xd7
              ;
              FUN_14008da10(*(char **)(param_2 + 0x30),puVar18[lVar10 * 0x1c + 0x13]);
              puVar15 = local_68;
              piVar30 = local_48;
            }
          }
          param_3 = local_a0;
          if (lVar26 != 0) {
            if (**(int **)(lVar26 + 0x20) != (int)*(short *)((longlong)piVar30 + 0x36)) {
              FUN_1400117e0((longlong *)param_1);
              goto LAB_14005fcbf;
            }
            if ((*(uint *)(lVar26 + 4) & 8) == 0) {
              if (*(int **)(lVar26 + 0x48) != (int *)0x0) {
                if ((((*(longlong *)(param_2 + 0x48) == 0) && ((int)*puVar15 < 2)) ||
                    ((*(uint *)(lVar26 + 4) & 0x8000000) != 0)) ||
                   (((*(longlong *)(lVar26 + 0x60) != 0 || ((param_2[7] & 8) != 0)) ||
                    ((puVar1[0x5e] & 4) != 0)))) {
                  if (((iVar16 == 0) && ((param_2[6] & 4) != 0)) &&
                     ((*puVar15 == 1 || ((puVar15[0x2d] & 10) != 0)))) {
                    iVar16 = 0;
                    goto LAB_14005fda3;
                  }
                }
                else {
                  FUN_140055d40((longlong)puVar1,*(int **)(lVar26 + 0x48));
                  *(undefined8 *)(lVar26 + 0x48) = 0;
                }
              }
              param_4 = (ulonglong)local_6c;
              uVar11 = FUN_14008dad0((longlong *)param_1,(undefined8 *)param_2,iVar16,local_6c);
              if ((((int)uVar11 != 0) && (iVar16 = -1, *(int *)(param_1 + 6) != 0)) ||
                 (puVar1[99] != '\0')) goto LAB_14005fcbf;
              puVar15 = *(uint **)(param_2 + 0x28);
              if (8 < *param_3) {
                local_50 = *(uint **)(param_2 + 0x48);
              }
            }
          }
LAB_14005fda3:
          iVar16 = iVar16 + 1;
          puVar18 = puVar15;
        } while (*(longlong *)(param_2 + 0x50) == 0);
      }
      uVar28 = FUN_14008e2c0((ulonglong *)param_1,param_2,(undefined8 *)param_3,param_4);
      if (*(longlong *)(param_2 + 0x58) == 0) {
        FUN_140090d70((longlong)param_1);
        return uVar28 & 0xffffffff;
      }
      return uVar28 & 0xffffffff;
    }
  }
  goto LAB_14005fcbf;
LAB_14005ff71:
  do {
    puVar31 = puVar15 + 0x1c;
    if ((*(longlong *)(puVar15 + 0x18) == 0) && (*(longlong *)(puVar15 + 6) != 0)) {
      local_48 = piVar30;
      FUN_140080800((longlong *)param_1);
      piVar30 = local_48;
    }
    if (*(uint **)(puVar15 + 0xc) != (uint *)0x0) {
      local_1a8 = (undefined **)((ulonglong)local_1a8 & 0xffffffff00000000);
      local_50 = *(uint **)(puVar15 + 0xc);
      FUN_14009ba40((longlong)param_2,(int *)&local_1a8);
      *(int *)((longlong)param_1 + 0x114) = *(int *)((longlong)param_1 + 0x114) + (int)local_1a8;
      if (((puVar1[0x5d] & 0x10) == 0) &&
         (((puVar15[0x12] & 0x80) == 0 ||
          ((*(char *)((longlong)*(int **)puVar31 + 0x12) != '\0' && (**(int **)puVar31 < 2)))))) {
        FUN_140090f70((longlong *)param_1,(longlong)local_50,*(char **)(param_2 + 0x30),
                      puVar15[0x13],puVar15[0x11] >> 5 & 1);
      }
      plVar12 = local_58;
      local_60 = (uint *)param_1[0x2a];
      param_1[0x2a] = *(undefined **)(puVar15 + 6);
      local_48 = piVar30;
      if (((piVar30 == (int *)0x0) && ((*local_68 == 1 || ((local_68[0x2d] & 10) != 0)))) &&
         (((puVar15[0x12] & 0x80) == 0 || (*(char *)(*(longlong *)puVar31 + 0x12) != '\0')))) {
        local_80 = (ulonglong)*(uint *)(local_58 + 0x13);
        uVar21 = *(uint *)(local_58 + 0x13) + 1;
        uVar8 = *(int *)(param_1 + 7) + 1;
        *(uint *)(param_1 + 7) = uVar8;
        puVar15[0xf] = uVar8;
        FUN_140053550((longlong)local_58,0xd,uVar8,0,uVar21);
        puVar15[0xe] = uVar21;
        local_140 = (undefined **)CONCAT71(local_140._1_7_,0xd);
        local_140 = (undefined **)CONCAT44(puVar15[0xf],(undefined4)local_140);
        local_138 = 0;
        local_128 = 0;
        uStack_134 = 0;
        local_130 = 0;
        puVar18 = puVar15 + 2;
        FUN_14007d180(param_1,'\x01',"CO-ROUTINE %!S",puVar18);
        puVar3 = local_50;
        FUN_14005fa20(param_1,(byte *)local_50,(byte *)&local_140,(ulonglong)puVar18);
        *(undefined2 *)(*(longlong *)(puVar15 + 10) + 0x3a) = *(undefined2 *)((longlong)puVar3 + 2);
        *(byte *)(puVar15 + 0x12) = (byte)puVar15[0x12] | 0x10;
        puVar15[0x10] = uStack_134;
        FUN_140081fe0((longlong)plVar12,puVar15[0xf]);
        puVar17 = &DAT_14011eb68;
        if (*(char *)(*plVar12 + 99) == '\0') {
          iVar16 = (int)plVar12[0x13] + -1;
          if (-1 < (int)local_80) {
            iVar16 = (int)local_80;
          }
          puVar17 = (undefined1 *)((longlong)iVar16 * 0x18 + plVar12[0x12]);
        }
        *(int *)(puVar17 + 8) = (int)plVar12[0x13];
        *(undefined1 *)((longlong)param_1 + 0x1f) = 0;
        *(undefined4 *)(param_1 + 5) = 0;
        piVar30 = local_48;
        param_3 = local_a0;
      }
      else {
        if ((puVar15[0x12] & 0x80) == 0) {
LAB_14006009f:
          uVar20 = FUN_1400911a0((longlong)local_68,(ulonglong)(puVar15 + 2));
          if (uVar20 == 0) {
            puVar18 = puVar15 + 2;
            uVar8 = *(int *)(param_1 + 7) + 1;
            *(uint *)(param_1 + 7) = uVar8;
            puVar15[0xf] = uVar8;
            local_80 = local_80 & 0xffffffff00000000;
            local_78 = (uint *)FUN_1400534d0((longlong)local_58,0x46,0,uVar8);
            puVar15[0xe] = (int)local_78 + 1;
            if ((puVar15[0x12] & 8) == 0) {
              uVar7 = FUN_140073c50((longlong)local_58,0x11);
              local_80 = CONCAT44(local_80._4_4_,uVar7);
            }
            local_140 = (undefined **)CONCAT71(local_140._1_7_,0xc);
            local_140 = (undefined **)CONCAT44(puVar15[0x13],(undefined4)local_140);
            local_138 = 0;
            local_128 = 0;
            uStack_134 = 0;
            local_130 = 0;
            FUN_14007d180(param_1,'\x01',"MATERIALIZE %!S",puVar18);
            puVar3 = local_50;
            FUN_14005fa20(param_1,(byte *)local_50,(byte *)&local_140,(ulonglong)puVar18);
            piVar30 = local_48;
            *(undefined2 *)(*(longlong *)(puVar15 + 10) + 0x3a) =
                 *(undefined2 *)((longlong)puVar3 + 2);
            if ((int)local_80 != 0) {
              puVar17 = &DAT_14011eb68;
              if (*(char *)(*local_58 + 99) == '\0') {
                iVar16 = (int)local_58[0x13] + -1;
                if (-1 < (int)local_80) {
                  iVar16 = (int)local_80;
                }
                puVar17 = (undefined1 *)((longlong)iVar16 * 0x18 + local_58[0x12]);
              }
              *(int *)(puVar17 + 8) = (int)local_58[0x13];
            }
            uVar7 = FUN_140073be0((longlong)local_58,0x42,puVar15[0xf]);
            puVar18 = local_78;
            if ((int)local_78 < 0) {
              puVar18 = (uint *)(ulonglong)((int)local_58[0x13] - 1);
            }
            puVar17 = &DAT_14011eb68;
            if (*(char *)(*local_58 + 99) == '\0') {
              puVar17 = (undefined1 *)((longlong)(int)puVar18 * 0x18 + local_58[0x12]);
            }
            *(undefined4 *)(puVar17 + 4) = uVar7;
            *(undefined1 *)((longlong)param_1 + 0x1f) = 0;
            *(undefined4 *)(param_1 + 5) = 0;
            if ((puVar15[0x12] & 0x88) == 0x80) {
              lVar26 = *(longlong *)puVar31;
              *(longlong *)(lVar26 + 4) = *(longlong *)(puVar15 + 0xe);
              *(uint *)(lVar26 + 0xc) = puVar15[0x13];
              *(undefined2 *)(lVar26 + 0x10) = *(undefined2 *)((longlong)local_50 + 2);
            }
            goto LAB_1400603cf;
          }
          if (*(int *)(uVar20 + 0x30) != 0) {
            FUN_1400534d0((longlong)local_58,0xc,*(undefined4 *)(uVar20 + 0x34),
                          *(int *)(uVar20 + 0x30));
          }
          FUN_1400534d0((longlong)local_58,0x70,puVar15[0x13],*(undefined4 *)(uVar20 + 0x44));
          uVar6 = *(undefined2 *)(*(longlong *)(uVar20 + 0x28) + 2);
        }
        else {
          lVar26 = *(longlong *)puVar31;
          if (*(int *)(lVar26 + 4) < 1) goto LAB_14006009f;
          FUN_1400534d0((longlong)local_58,0xc,*(undefined4 *)(lVar26 + 8),*(int *)(lVar26 + 4));
          if (puVar15[0x13] != *(uint *)(lVar26 + 0xc)) {
            FUN_1400534d0((longlong)local_58,0x70,puVar15[0x13],*(uint *)(lVar26 + 0xc));
          }
          uVar6 = *(undefined2 *)(lVar26 + 0x10);
        }
        *(undefined2 *)((longlong)local_50 + 2) = uVar6;
        piVar30 = local_48;
      }
LAB_1400603cf:
      if (puVar1[99] != '\0') goto LAB_14005fcbf;
      local_1a8 = (undefined **)((ulonglong)local_1a8 & 0xffffffff00000000);
      FUN_14009ba40((longlong)param_2,(int *)&local_1a8);
      *(int *)((longlong)param_1 + 0x114) = *(int *)((longlong)param_1 + 0x114) - (int)local_1a8;
      param_1[0x2a] = (undefined *)local_60;
      puVar18 = local_68;
    }
    piVar30 = (int *)((longlong)piVar30 + 1);
    puVar15 = puVar31;
  } while ((longlong)piVar30 < (longlong)(int)*puVar18);
  local_50 = local_178;
LAB_14006042e:
  puVar18 = *(uint **)(param_2 + 0x20);
  local_78 = *(uint **)(param_2 + 0x30);
  local_60 = *(uint **)(param_2 + 0x38);
  local_f0 = *(byte **)(param_2 + 0x40);
  bVar5 = (byte)*(uint *)(param_2 + 4);
  local_d4 = bVar5 & 1;
  local_80 = CONCAT71(local_80._1_7_,bVar5) & 0xffffffffffffff01;
  if ((((*(uint *)(param_2 + 4) & 9) == 1) &&
      (uVar11 = FUN_14007cd10((int *)local_50,(int *)puVar18,0xffffffff), (int)uVar11 == 0)) &&
     (*(longlong *)(param_2 + 0x70) == 0)) {
    param_2[4] = param_2[4] & 0xfe;
    local_60 = (uint *)FUN_14007f0d0((longlong)puVar1,(int *)puVar18,0);
    *(uint **)(param_2 + 0x38) = local_60;
    param_2[4] = param_2[4] | 8;
  }
  puVar15 = local_50;
  if (local_50 == (uint *)0x0) {
    uVar8 = 0xffffffff;
  }
  else {
    plVar12 = FUN_140091270((ulonglong *)param_1,local_50,0,*puVar18);
    iVar16 = *(int *)((longlong)param_1 + 0x34);
    *(int *)((longlong)param_1 + 0x34) = iVar16 + 1;
    uStack_170 = CONCAT44(iVar16,(int)uStack_170);
    uVar8 = FUN_140073cc0(local_58,0x73,iVar16,*puVar15 + 1 + *puVar18,0,plVar12,0xfffffff7);
  }
  uStack_160 = CONCAT44(uStack_160._4_4_,uVar8);
  if (*param_3 == 0xc) {
    FUN_1400534d0((longlong)local_58,0x73,*(undefined4 *)(param_3 + 4),*puVar18);
  }
  local_108 = *(int *)((longlong)param_1 + 0x44) - 1;
  *(uint *)((longlong)param_1 + 0x44) = local_108;
  if ((param_2[5] & 0x40) == 0) {
    param_2[2] = 0x40;
    param_2[3] = 1;
  }
  FUN_1400913d0((ulonglong *)param_1,(longlong)param_2,local_108);
  if ((*(int *)(param_2 + 8) == 0) && (-1 < (int)uVar8)) {
    if (*(char *)(*local_58 + 99) == '\0') {
      puVar17 = (undefined1 *)((ulonglong)uVar8 * 0x18 + local_58[0x12]);
    }
    else {
      puVar17 = &DAT_14011eb68;
    }
    *puVar17 = 0x75;
    local_158 = local_158 | 0x100000000;
  }
  if ((param_2[4] & 1) == 0) {
    local_c8 = 0;
  }
  else {
    iVar16 = *(int *)((longlong)param_1 + 0x34);
    *(int *)((longlong)param_1 + 0x34) = iVar16 + 1;
    local_d0 = iVar16;
    plVar12 = FUN_140091270((ulonglong *)param_1,*(uint **)(param_2 + 0x20),0,0);
    uVar11 = 0;
    local_cc = FUN_140073cc0(local_58,0x73,iVar16,0,0,plVar12,0xfffffff7);
    local_c8 = (uint)CONCAT71((int7)((ulonglong)uVar11 >> 8),3);
    if (0 < (longlong)(int)local_58[0x13]) {
      *(undefined2 *)(local_58[0x12] + -0x16 + (longlong)(int)local_58[0x13] * 0x18) = 8;
    }
  }
  local_d3 = (byte)local_c8;
  if (local_60 == (uint *)0x0 && local_6c == 0) {
    uVar7 = *(undefined4 *)(param_2 + 4);
    uVar33 = (ushort)(byte)local_80;
    lVar26 = *(longlong *)(param_2 + 0x70);
    if (lVar26 != 0) {
      FUN_140091960((ulonglong *)param_1,(longlong)param_2);
    }
    plVar12 = FUN_140091ff0(param_1,local_68,local_78,(int *)local_50,*(int **)(param_2 + 0x20),
                            (ushort)uVar7 & 0x4000 | uVar33 << 8,(int)*(short *)(param_2 + 2));
    if (plVar12 == (longlong *)0x0) goto LAB_14005fcbf;
    if ((short)plVar12[9] < *(short *)(param_2 + 2)) {
      *(short *)(param_2 + 2) = (short)plVar12[9];
    }
    if ((byte)local_80 != '\0') {
      bVar5 = *(byte *)((longlong)plVar12 + 0x43);
      if (bVar5 != 0) {
        local_c8 = (uint)bVar5;
        local_d3 = bVar5;
      }
    }
    if (local_50 == (uint *)0x0) {
LAB_1400607bb:
      if (-1 < (int)uVar8) {
        FUN_14007f080(local_58,uVar8);
      }
    }
    else {
      uStack_170 = CONCAT44(uStack_170._4_4_,(int)*(char *)((longlong)plVar12 + 0x41));
      if ((*(byte *)((longlong)plVar12 + 0x44) & 4) == 0) {
        plVar19 = plVar12 + 6;
      }
      else {
        plVar19 = (longlong *)
                  ((longlong)plVar12 + (ulonglong)((uint)*(byte *)(plVar12 + 8) * 0x60) + 0x310);
      }
      local_158 = CONCAT44(local_158._4_4_,(int)*plVar19);
      if (*local_50 == (int)*(char *)((longlong)plVar12 + 0x41)) {
        local_178 = (uint *)0x0;
        goto LAB_1400607bb;
      }
    }
    if (lVar26 != 0) {
      iVar16 = *(int *)((longlong)param_1 + 0x44);
      local_68 = (uint *)CONCAT44(local_68._4_4_,iVar16 + -2);
      uVar8 = iVar16 - 3;
      *(uint *)((longlong)param_1 + 0x44) = uVar8;
      iVar27 = *(int *)(param_1 + 7) + 1;
      *(int *)(param_1 + 7) = iVar27;
      FUN_140093880((ulonglong *)param_1,(longlong)param_2,plVar12,iVar27,iVar16 - 1U);
      plVar12 = local_58;
      FUN_1400534d0((longlong)local_58,0xb,0,uVar8);
      FUN_14007a1f0((longlong)plVar12,iVar16 - 1U);
      local_158 = local_158 & 0xffffffff00000000;
      uVar21 = (uint)local_68;
      FUN_1400953b0((ulonglong *)param_1,(longlong)param_2,-1,(longlong *)&local_178,
                    (longlong)&local_d4,local_a0,(uint)local_68,uVar8);
      FUN_14007a1f0((longlong)plVar12,uVar21);
      FUN_140073be0((longlong)plVar12,0x42,iVar27);
      goto LAB_140061ba4;
    }
    FUN_1400953b0((ulonglong *)param_1,(longlong)param_2,-1,(longlong *)&local_178,
                  (longlong)&local_d4,local_a0,(int)plVar12[6],
                  *(undefined4 *)((longlong)plVar12 + 0x34));
    FUN_140096800(plVar12);
  }
  else {
    if (local_60 == (uint *)0x0) {
      param_2[2] = 0;
      param_2[3] = 0;
      local_6c = CONCAT31(local_6c._1_3_,1);
    }
    else {
      puVar15 = *(uint **)(param_2 + 0x20);
      uVar8 = *puVar15;
      if (0 < (int)uVar8) {
        if ((uVar8 & 7) == 0) {
          puVar15 = puVar15 + 2;
          uVar21 = uVar8;
        }
        else {
          uVar21 = 0;
          puVar13 = (undefined2 *)((longlong)puVar15 + 0x22);
          do {
            puVar14 = puVar13;
            *puVar14 = 0;
            uVar21 = uVar21 + 1;
            puVar13 = puVar14 + 0x10;
          } while ((uVar8 & 7) != uVar21);
          puVar15 = (uint *)(puVar14 + 3);
          uVar21 = uVar8 - uVar21;
        }
        if (7 < uVar8) {
          iVar16 = uVar21 + 8;
          puVar13 = (undefined2 *)((longlong)puVar15 + 0xfa);
          do {
            puVar13[-0x70] = 0;
            puVar13[-0x60] = 0;
            puVar13[-0x50] = 0;
            puVar13[-0x40] = 0;
            puVar13[-0x30] = 0;
            puVar13[-0x20] = 0;
            puVar13[-0x10] = 0;
            *puVar13 = 0;
            iVar16 = iVar16 + -8;
            puVar13 = puVar13 + 0x80;
          } while (8 < iVar16);
        }
      }
      uVar8 = *local_60;
      if (0 < (int)uVar8) {
        if ((uVar8 & 7) == 0) {
          puVar15 = local_60 + 2;
          uVar21 = uVar8;
        }
        else {
          uVar21 = 0;
          puVar13 = (undefined2 *)((longlong)local_60 + 0x22);
          do {
            puVar14 = puVar13;
            *puVar14 = 0;
            uVar21 = uVar21 + 1;
            puVar13 = puVar14 + 0x10;
          } while ((uVar8 & 7) != uVar21);
          puVar15 = (uint *)(puVar14 + 3);
          uVar21 = uVar8 - uVar21;
        }
        if (7 < uVar8) {
          iVar16 = uVar21 + 8;
          puVar13 = (undefined2 *)((longlong)puVar15 + 0xfa);
          do {
            puVar13[-0x70] = 0;
            puVar13[-0x60] = 0;
            puVar13[-0x50] = 0;
            puVar13[-0x40] = 0;
            puVar13[-0x30] = 0;
            puVar13[-0x20] = 0;
            puVar13[-0x10] = 0;
            *puVar13 = 0;
            iVar16 = iVar16 + -8;
            puVar13 = puVar13 + 0x80;
          } while (8 < iVar16);
        }
      }
      if (0x42 < *(short *)(param_2 + 2)) {
        param_2[2] = 0x42;
        param_2[3] = 0;
      }
      local_6c = CONCAT31(local_6c._1_3_,1);
      if ((local_50 != (uint *)0x0) && (uVar8 = *local_60, uVar8 == *local_50)) {
        if (0 < (int)uVar8) {
          if (uVar8 < 4) {
            uVar20 = 0;
          }
          else {
            lVar26 = 0x78;
            uVar20 = 0;
            do {
              *(byte *)((longlong)local_60 + lVar26 + -0x60) =
                   *(byte *)((longlong)local_50 + lVar26 + -0x60) & 1;
              *(byte *)((longlong)local_60 + lVar26 + -0x40) =
                   *(byte *)((longlong)local_50 + lVar26 + -0x40) & 1;
              *(byte *)((longlong)local_60 + lVar26 + -0x20) =
                   *(byte *)((longlong)local_50 + lVar26 + -0x20) & 1;
              *(byte *)((longlong)local_60 + lVar26) = *(byte *)((longlong)local_50 + lVar26) & 1;
              uVar20 = uVar20 + 4;
              lVar26 = lVar26 + 0x80;
            } while ((uVar8 & 0x7ffffffc) != uVar20);
            if ((uVar8 & 3) == 0) goto LAB_140060ada;
          }
          uVar22 = 0;
          do {
            *(byte *)((longlong)local_60 + uVar22 + uVar20 * 0x20 + 0x18) =
                 *(byte *)((longlong)local_50 + uVar22 + uVar20 * 0x20 + 0x18) & 1;
            uVar22 = uVar22 + 0x20;
          } while ((uVar8 & 3) << 5 != uVar22);
        }
LAB_140060ada:
        uVar11 = FUN_14007cd10((int *)local_60,(int *)local_50,0xffffffff);
        local_6c = CONCAT31(local_6c._1_3_,(int)uVar11 != 0);
      }
    }
    local_84 = *(int *)((longlong)param_1 + 0x44) - 1;
    *(uint *)((longlong)param_1 + 0x44) = local_84;
    piVar30 = (int *)FUN_14000e500(puVar1,0x40);
    if (piVar30 != (int *)0x0) {
      FUN_1400896f0((longlong *)param_1,FUN_1400978a0,(longlong)piVar30);
    }
    if (puVar1[99] != '\0') goto LAB_14005fcbf;
    piVar30[0xf] = *(int *)(param_2 + 0x10);
    local_118 = 0;
    uStack_110 = 0;
    local_128 = 0;
    uStack_120 = 0;
    local_138 = SUB84(local_68,0);
    uStack_134 = (uint)((ulonglong)local_68 >> 0x20);
    local_130 = SUB84(piVar30,0);
    uStack_12c = (undefined4)((ulonglong)piVar30 >> 0x20);
    piVar30[4] = *(int *)(param_1 + 7) + 1;
    if (local_60 == (uint *)0x0) {
      uVar8 = 0;
    }
    else {
      uVar8 = *local_60;
    }
    piVar30[3] = uVar8;
    *(uint **)(piVar30 + 6) = local_60;
    local_140 = param_1;
    local_48 = piVar30;
    FUN_140097aa0(&local_140,(int *)puVar18);
    FUN_140097aa0(&local_140,(int *)local_50);
    if (local_f0 != (byte *)0x0) {
      if (local_60 != (uint *)0x0) {
        local_198 = (code *)0x0;
        pcStack_190 = (code *)0x0;
        local_188 = 0;
        local_1a0 = FUN_1400afa90;
        if (*(longlong *)(param_2 + 0x40) != 0) {
          local_1a8 = param_1;
          local_180 = param_2;
          FUN_14007c080((longlong)&local_1a8,*(longlong *)(param_2 + 0x40));
        }
        local_78 = *(uint **)(param_2 + 0x30);
      }
      local_1a0 = FUN_1400afc60;
      local_198 = FUN_140099b80;
      pcStack_190 = FUN_140099b90;
      local_188 = local_188 & 0xffffffff00000000;
      local_1a8 = (undefined **)0x0;
      local_180 = (byte *)&local_140;
      FUN_14007c080((longlong)&local_1a8,(longlong)local_f0);
    }
    local_48[0xb] = local_48[10];
    if (((*(longlong *)(param_2 + 0x38) == 0) && (*(longlong *)(param_2 + 0x40) == 0)) &&
       (local_48[0xe] == 1)) {
      uVar11 = FUN_140097bb0((longlong)puVar1,**(longlong **)(local_48 + 0xc),&local_100);
      local_50 = (uint *)CONCAT44(local_50._4_4_,(int)uVar11);
    }
    else {
      local_50 = (uint *)((ulonglong)local_50 & 0xffffffff00000000);
    }
    uVar20 = (ulonglong)(uint)local_48[0xe];
    if (0 < local_48[0xe]) {
      lVar10 = 0;
      lVar26 = 0;
      uVar8 = (uint)local_118;
      do {
        lVar24 = *(longlong *)(*(longlong *)(local_48 + 0xc) + lVar10);
        local_118 = CONCAT44(local_118._4_4_,uVar8) | 0x20000;
        FUN_140097aa0(&local_140,*(int **)(lVar24 + 0x20));
        if ((*(byte *)(lVar24 + 7) & 1) != 0) {
          FUN_140097b50(&local_140,*(longlong *)(*(longlong *)(lVar24 + 0x40) + 0x48));
        }
        uVar8 = (uint)local_118 & 0xfffdffff;
        local_118 = local_118 & 0xfffffffffffdffff;
        lVar26 = lVar26 + 1;
        uVar20 = (ulonglong)local_48[0xe];
        lVar10 = lVar10 + 0x20;
      } while (lVar26 < (longlong)uVar20);
    }
    iVar16 = *(int *)(param_1 + 7);
    local_48[5] = iVar16;
    if (puVar1[99] != '\0') goto LAB_14005fcbf;
    iVar27 = (int)uVar20;
    if (local_60 == (uint *)0x0) {
      puVar9 = (undefined8 *)FUN_1400988c0((longlong)param_2,(longlong)local_48);
      if (puVar9 == (undefined8 *)0x0) {
        if (local_48[0xb] == 0) {
          if ((iVar27 != 1) || (*(int *)((longlong)*(longlong **)(local_48 + 0xc) + 0x14) < 0)) {
LAB_140061a4d:
            local_60 = (uint *)0x0;
            goto LAB_140061a50;
          }
          piVar30 = *(int **)(**(longlong **)(local_48 + 0xc) + 0x20);
          local_60 = (uint *)0x0;
          uVar33 = 0x500;
          if (piVar30 == (int *)0x0) {
            uVar33 = 0;
          }
        }
        else {
          local_60 = (uint *)0x0;
          uVar22 = 0;
          if (iVar27 < 1) {
LAB_140061041:
            if ((int)uVar22 != iVar27) goto LAB_140061a4d;
          }
          else {
            plVar12 = (longlong *)(*(longlong *)(local_48 + 0xc) + 8);
            uVar22 = 0;
            do {
              if (((*(byte *)(plVar12[-1] + 7) & 1) == 0) && ((*(byte *)(*plVar12 + 4) & 0x20) != 0)
                 ) goto LAB_140061041;
              uVar22 = uVar22 + 1;
              plVar12 = plVar12 + 4;
            } while ((uVar20 & 0xffffffff) != uVar22);
          }
          uVar8 = iVar16 + 1;
          *(uint *)(param_1 + 7) = uVar8;
          FUN_1400534d0((longlong)local_58,0x46,0,uVar8);
          local_60 = (uint *)(ulonglong)uVar8;
LAB_140061a50:
          piVar30 = (int *)0x0;
          uVar33 = 0;
        }
        piVar4 = local_48;
        FUN_140098600((ulonglong *)param_1,(longlong)local_48);
        plVar12 = FUN_140091ff0(param_1,local_68,local_78,local_100,piVar30,uVar33 | (byte)local_50,
                                0);
        if (plVar12 == (longlong *)0x0) goto LAB_14005fcbf;
        bVar5 = *(byte *)((longlong)plVar12 + 0x43);
        FUN_140097db0((ulonglong *)param_1,(int)local_60,(undefined1 *)piVar4,(uint)bVar5);
        if (bVar5 != 0) {
          FUN_140098770((longlong)param_1,(uint)bVar5,
                        *(undefined4 *)(*(longlong *)(local_48 + 0xc) + 0x14),
                        *(int *)(*(longlong *)(local_48 + 0xc) + 0x18));
        }
        if ((int)local_60 != 0) {
          FUN_1400534d0((longlong)local_58,0x46,1,(int)local_60);
        }
        if ((byte)local_50 != '\0') {
          FUN_1400989a0((longlong)local_58,(longlong)plVar12);
        }
        FUN_140096800(plVar12);
        FUN_140098470((longlong)param_1,(longlong)local_48);
      }
      else {
        if (puVar9[0xc] == 0) {
          uVar8 = 0xffff8000;
        }
        else {
          plVar12 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
          uVar8 = 0xffffffff;
          do {
            uVar8 = uVar8 + 1;
            lVar26 = *plVar12;
            plVar12 = plVar12 + 4;
          } while (lVar26 != puVar9[0xc]);
        }
        local_68 = (uint *)(ulonglong)*(uint *)((longlong)param_1 + 0x34);
        *(uint *)((longlong)param_1 + 0x34) = *(uint *)((longlong)param_1 + 0x34) + 1;
        uVar7 = *(undefined4 *)(puVar9 + 5);
        FUN_14007ec30((longlong *)param_1,uVar8);
        lVar26 = 0;
        FUN_140074560((longlong *)param_1,uVar8,*(int *)(puVar9 + 5),'\0',*puVar9);
        if ((*(byte *)(puVar9 + 6) & 0x80) != 0) {
          for (lVar26 = puVar9[2]; lVar26 != 0; lVar26 = *(longlong *)(lVar26 + 0x28)) {
            if ((*(uint *)(lVar26 + 100) & 3) == 2) goto LAB_140061161;
          }
          lVar26 = 0;
        }
LAB_140061161:
        if ((*(byte *)(*(longlong *)(param_2 + 0x28) + 0x48) & 1) == 0) {
          for (lVar10 = puVar9[2]; lVar10 != 0; lVar10 = *(longlong *)(lVar10 + 0x28)) {
            if ((*(byte *)(lVar10 + 100) & 4) == 0) {
              if (((*(short *)(lVar10 + 0x5c) < *(short *)((longlong)puVar9 + 0x3c)) &&
                  (*(longlong *)(lVar10 + 0x48) == 0)) &&
                 ((lVar26 == 0 || (*(short *)(lVar10 + 0x5c) < *(short *)(lVar26 + 0x5c))))) {
                lVar26 = lVar10;
              }
            }
          }
        }
        if (lVar26 == 0) {
          FUN_140011af0(local_58,100,(int)local_68,uVar7,uVar8,1);
        }
        else {
          local_50 = (uint *)CONCAT44(local_50._4_4_,*(undefined4 *)(lVar26 + 0x58));
          plVar12 = (longlong *)FUN_140074710((ulonglong *)param_1,lVar26);
          FUN_140011af0(local_58,100,(int)local_68,(int)local_50,uVar8,1);
          if (plVar12 != (longlong *)0x0) {
            FUN_140011cb0(local_58,-1,plVar12,0xfffffff7);
          }
        }
        plVar12 = local_58;
        uVar7 = SUB84(local_68,0);
        FUN_1400534d0((longlong)local_58,0x60,uVar7,
                      *(undefined4 *)(*(longlong *)(local_48 + 0xc) + 0x10));
        FUN_140073be0((longlong)plVar12,0x78,uVar7);
        FUN_140098930(param_1,puVar9,lVar26);
      }
      uVar8 = local_84;
      local_178 = (uint *)0x0;
      FUN_14007a650((ulonglong *)param_1,local_f0,(ulonglong)local_84,0x10);
      FUN_1400953b0((ulonglong *)param_1,(longlong)param_2,-1,(longlong *)0x0,0,local_a0,uVar8,uVar8
                   );
    }
    else {
      if ((((iVar27 == 1) && (-1 < *(int *)((longlong)*(longlong **)(local_48 + 0xc) + 0x14))) &&
          (lVar26 = **(longlong **)(local_48 + 0xc), lVar26 != 0)) &&
         (((*(byte *)(lVar26 + 5) & 8) == 0 && (*(longlong *)(lVar26 + 0x20) != 0)))) {
        pcVar23 = *(char **)(*(longlong *)(lVar26 + 0x20) + 8);
        if (pcVar23 == (char *)0x0) {
          pcVar23 = (char *)0x0;
        }
        else {
          pcVar23 = FUN_14007fd20((longlong)puVar1,pcVar23,0,(undefined8 *)0x0);
        }
        piVar30 = (int *)FUN_14007f0d0((longlong)puVar1,(int *)local_60,0);
        local_90 = FUN_1400621d0((longlong *)param_1,piVar30,pcVar23);
        uVar7 = 0x500;
        if (local_90 == (int *)0x0) {
          uVar7 = 0;
        }
        local_50 = (uint *)CONCAT44(local_50._4_4_,uVar7);
      }
      else {
        local_90 = (int *)0x0;
        local_50 = (uint *)((ulonglong)local_50 & 0xffffffff00000000);
      }
      piVar30 = local_48;
      iVar16 = *(int *)((longlong)param_1 + 0x34);
      *(int *)((longlong)param_1 + 0x34) = iVar16 + 1;
      local_48[1] = iVar16;
      local_a4 = 0;
      local_f8 = FUN_140091270((ulonglong *)param_1,local_60,0,local_48[10]);
      plVar12 = local_58;
      local_104 = FUN_140073cc0(local_58,0x75,piVar30[1],piVar30[3],0,local_f8,0xfffffff7);
      puVar15 = local_60;
      uVar8 = *(uint *)(param_1 + 7);
      local_b0 = (ulonglong)uVar8;
      local_e8 = (ulonglong)*(uint *)((longlong)param_1 + 0x44);
      local_bc = uVar8 + 2;
      local_b8 = uVar8 + 4;
      uVar29 = *(uint *)((longlong)param_1 + 0x44) - 2;
      *(uint *)((longlong)param_1 + 0x44) = uVar29;
      local_c4 = uVar8 + 5;
      uVar21 = *local_60;
      *(uint *)(param_1 + 7) = uVar8 + uVar21 + 4 + uVar21;
      FUN_1400534d0((longlong)plVar12,0x46,0,local_bc);
      iVar16 = local_b8;
      FUN_140053550((longlong)plVar12,0x49,0,local_c4,*puVar15 + local_b8);
      local_c0 = uVar29;
      FUN_1400534d0((longlong)plVar12,0xc,iVar16,uVar29);
      local_e0 = FUN_140091ff0(param_1,local_68,local_78,(int *)local_60,local_90,
                               (ushort)local_50 | (ushort)((byte)local_6c ^ 1) << 9 | 0x40,0);
      if (local_e0 == (longlong *)0x0) {
        if (local_90 != (int *)0x0) {
          FUN_140055d40((longlong)puVar1,local_90);
        }
        goto LAB_14005fcbf;
      }
      local_b4 = (uint)*(byte *)((longlong)local_e0 + 0x43);
      local_98 = 0;
      local_68 = (uint *)CONCAT44(local_68._4_4_,(int)*(char *)((longlong)local_e0 + 0x41));
      local_50 = (uint *)CONCAT44(local_50._4_4_,*local_60);
      if (*local_60 != (int)*(char *)((longlong)local_e0 + 0x41)) {
        if ((byte)local_80 == '\0') {
          pcVar23 = "GROUP BY";
        }
        else {
          pcVar23 = "GROUP BY";
          if ((param_2[4] & 1) == 0) {
            pcVar23 = "DISTINCT";
          }
        }
        FUN_14007d180(param_1,'\0',"USE TEMP B-TREE FOR %s",pcVar23);
        uVar8 = *local_60;
        local_80 = (ulonglong)uVar8;
        uVar29 = local_48[10];
        local_78 = (uint *)CONCAT44(local_78._4_4_,uVar8);
        if (0 < (int)uVar29) {
          if (uVar29 == 1) {
            uVar20 = 0;
            local_78 = (uint *)CONCAT44(local_78._4_4_,uVar8);
          }
          else {
            psVar25 = (short *)(*(longlong *)(local_48 + 8) + 0x3a);
            uVar20 = 0;
            local_78 = (uint *)CONCAT44(local_78._4_4_,uVar8);
            uVar28 = local_80;
            do {
              uVar32 = (uint)((int)uVar28 <= (int)psVar25[-0x10]);
              iVar16 = (int)uVar28 + uVar32;
              uVar8 = (uint)(iVar16 <= *psVar25);
              local_78 = (uint *)CONCAT44(local_78._4_4_,(int)local_78 + uVar32 + uVar8);
              uVar8 = iVar16 + uVar8;
              uVar28 = (ulonglong)uVar8;
              uVar20 = uVar20 + 2;
              psVar25 = psVar25 + 0x20;
            } while ((uVar29 & 0x7ffffffe) != uVar20);
            if ((uVar29 & 1) == 0) goto LAB_14006130e;
          }
          local_78 = (uint *)CONCAT44(local_78._4_4_,
                                      (uint)((int)uVar8 <=
                                            (int)*(short *)(*(longlong *)(local_48 + 8) + 0x1a +
                                                           uVar20 * 0x20)) + (int)local_78);
        }
LAB_14006130e:
        iVar16 = FUN_140078720((longlong)param_1,(int)local_78);
        local_98 = CONCAT44(extraout_var_00,iVar16);
        FUN_140078780((ulonglong *)param_1,(ushort *)local_60,iVar16,0,0);
        piVar30 = local_48;
        iVar16 = local_48[10];
        if (0 < iVar16) {
          lVar10 = 0x1a;
          lVar26 = 0;
          do {
            lVar24 = *(longlong *)(piVar30 + 8);
            iVar27 = (int)local_80;
            if ((int)local_80 <= *(short *)(lVar24 + lVar10)) {
              FUN_14007ac70(local_58,*(longlong *)(lVar24 + -0x1a + lVar10),
                            *(int *)(lVar24 + -10 + lVar10),(int)*(short *)(lVar24 + -2 + lVar10),
                            (int)local_98 + (int)local_80);
              local_80 = (ulonglong)(iVar27 + 1);
              iVar16 = piVar30[10];
            }
            lVar26 = lVar26 + 1;
            lVar10 = lVar10 + 0x20;
          } while (lVar26 < iVar16);
        }
        plVar12 = local_58;
        if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
          iVar16 = *(int *)(param_1 + 7) + 1;
          *(int *)(param_1 + 7) = iVar16;
        }
        else {
          bVar5 = *(char *)((longlong)param_1 + 0x1f) - 1;
          *(byte *)((longlong)param_1 + 0x1f) = bVar5;
          iVar16 = *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200);
        }
        FUN_140053550((longlong)local_58,0x5f,(int)local_98,(int)local_78,iVar16);
        FUN_1400534d0((longlong)plVar12,0x89,local_48[1],iVar16);
        if (iVar16 != 0) {
          bVar5 = *(byte *)((longlong)param_1 + 0x1f);
          if ((ulonglong)bVar5 < 8) {
            *(byte *)((longlong)param_1 + 0x1f) = bVar5 + 1;
            *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200) = iVar16;
          }
        }
        if ((int)local_78 == 1) {
          if ((int)local_98 != 0) {
            bVar5 = *(byte *)((longlong)param_1 + 0x1f);
            if ((ulonglong)bVar5 < 8) {
              *(byte *)((longlong)param_1 + 0x1f) = bVar5 + 1;
              *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200) = (int)local_98;
            }
          }
        }
        else if (*(int *)(param_1 + 5) < (int)local_78) {
          *(int *)(param_1 + 5) = (int)local_78;
          *(int *)((longlong)param_1 + 0x2c) = (int)local_98;
        }
        FUN_140096800(local_e0);
        plVar12 = local_58;
        uVar8 = *(uint *)((longlong)param_1 + 0x34);
        local_98 = (ulonglong)uVar8;
        *(uint *)((longlong)param_1 + 0x34) = uVar8 + 1;
        local_48[2] = uVar8;
        if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
          local_a4 = *(int *)(param_1 + 7) + 1;
          *(int *)(param_1 + 7) = local_a4;
        }
        else {
          bVar5 = *(char *)((longlong)param_1 + 0x1f) - 1;
          *(byte *)((longlong)param_1 + 0x1f) = bVar5;
          local_a4 = *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200);
        }
        FUN_140053550((longlong)local_58,0x77,uVar8,local_a4,(int)local_78);
        piVar30 = local_48;
        FUN_1400534d0((longlong)plVar12,0x24,local_48[1],local_84);
        *(undefined1 *)((longlong)piVar30 + 1) = 1;
      }
      if (((byte)local_6c == '\0') && ((puVar1[0x5c] & 4) == 0)) {
        if (((int)local_50 != (uint)local_68) || ((*(byte *)((longlong)local_e0 + 0x44) & 8) != 0))
        {
          local_178 = (uint *)0x0;
          FUN_14007f080(local_58,(int)uStack_160);
          goto LAB_14006158f;
        }
        local_78 = (uint *)CONCAT44(local_78._4_4_,(int)local_58[0x13]);
      }
      else {
LAB_14006158f:
        local_78 = (uint *)CONCAT44(local_78._4_4_,(int)local_58[0x13]);
        if ((int)local_50 != (uint)local_68) {
          FUN_140053550((longlong)local_58,0x83,local_48[1],local_a4,(int)local_98);
        }
      }
      puVar15 = local_60;
      iVar16 = (int)local_b0 + uVar21 + 5;
      local_80 = CONCAT44(local_80._4_4_,iVar16);
      uVar8 = *local_60;
      if (0 < (int)uVar8) {
        puVar31 = local_60 + 2;
        lVar26 = 0;
        do {
          iVar27 = (int)lVar26;
          if ((int)local_50 == (uint)local_68) {
            *(undefined1 *)local_48 = 1;
            FUN_1400740c0((longlong)param_1,*(longlong *)puVar31,iVar16 + iVar27);
          }
          else {
            FUN_140053550((longlong)local_58,0x5c,(int)local_98,iVar27,iVar16 + iVar27);
          }
          lVar26 = lVar26 + 1;
          uVar8 = *puVar15;
          puVar31 = puVar31 + 8;
        } while (lVar26 < (int)uVar8);
      }
      plVar12 = local_58;
      iVar16 = local_c4;
      local_6c = (int)local_b0 + 3;
      local_e8 = (ulonglong)((int)local_e8 - 1);
      if (local_f8 != (longlong *)0x0) {
        *(int *)local_f8 = (int)*local_f8 + 1;
      }
      local_b0 = (ulonglong)((int)local_b0 + 1);
      uVar7 = (int)local_80;
      FUN_140073cc0(local_58,0x58,local_c4,(int)local_80,uVar8,local_f8,0xfffffff7);
      iVar27 = (int)plVar12[0x13];
      FUN_140053550((longlong)plVar12,0x10,iVar27 + 1,0,iVar27 + 1);
      FUN_140097d30((longlong)param_1,uVar7,iVar16,*local_60);
      FUN_1400534d0((longlong)plVar12,0xc,local_6c,(int)local_e8);
      FUN_1400534d0((longlong)plVar12,0x31,local_bc,local_84);
      FUN_1400534d0((longlong)plVar12,0xc,local_b8,local_c0);
      if (*(char *)(*plVar12 + 99) == '\0') {
        iVar16 = (int)plVar12[0x13] + -1;
        if (-1 < iVar27) {
          iVar16 = iVar27;
        }
        puVar17 = (undefined1 *)((longlong)iVar16 * 0x18 + local_58[0x12]);
      }
      else {
        puVar17 = &DAT_14011eb68;
      }
      *(int *)(puVar17 + 8) = (int)plVar12[0x13];
      iVar16 = (int)local_b0;
      FUN_140097db0((ulonglong *)param_1,iVar16,(undefined1 *)local_48,local_b4);
      FUN_1400534d0((longlong)local_58,0x46,1,iVar16);
      if ((int)local_50 == (uint)local_68) {
        FUN_140096800(local_e0);
        FUN_14007f080(local_58,local_104);
      }
      else {
        FUN_1400534d0((longlong)local_58,3,local_48[1],(int)local_78);
      }
      if (local_90 != (int *)0x0) {
        FUN_140055d40((longlong)puVar1,local_90);
      }
      plVar12 = local_58;
      uVar8 = local_6c;
      uVar21 = (uint)local_e8;
      FUN_1400534d0((longlong)local_58,0xc,local_6c,uVar21);
      FUN_140074180((longlong)plVar12,local_84);
      local_68 = (uint *)CONCAT44(local_68._4_4_,(int)plVar12[0x13]);
      FUN_1400534d0((longlong)plVar12,0x46,1,local_bc);
      FUN_140073be0((longlong)plVar12,0x42,uVar8);
      FUN_14007a1f0((longlong)plVar12,uVar21);
      lVar26 = plVar12[0x13];
      FUN_1400534d0((longlong)plVar12,0x31,(int)local_b0,(int)lVar26 + 2);
      uVar8 = local_6c;
      FUN_140073be0((longlong)plVar12,0x42,local_6c);
      piVar30 = local_48;
      FUN_140098470((longlong)param_1,(longlong)local_48);
      uVar21 = (int)lVar26 + 1;
      FUN_14007a650((ulonglong *)param_1,local_f0,(ulonglong)uVar21,0x10);
      FUN_1400953b0((ulonglong *)param_1,(longlong)param_2,-1,(longlong *)&local_178,
                    (longlong)&local_d4,local_a0,uVar21,(uint)local_68);
      FUN_140073be0((longlong)plVar12,0x42,uVar8);
      FUN_14007a1f0((longlong)plVar12,local_c0);
      FUN_140098600((ulonglong *)param_1,(longlong)piVar30);
      FUN_1400534d0((longlong)plVar12,0x46,0,(int)local_b0);
      FUN_140073be0((longlong)plVar12,0x42,local_b8);
      if (local_b4 != 0) {
        FUN_140098770((longlong)param_1,local_b4,
                      *(undefined4 *)(*(longlong *)(local_48 + 0xc) + 0x14),
                      *(int *)(*(longlong *)(local_48 + 0xc) + 0x18));
      }
    }
    plVar12 = local_58;
    uVar8 = local_84;
LAB_140061ba4:
    FUN_14007a1f0((longlong)plVar12,uVar8);
  }
  if ((char)local_c8 == '\x03') {
    FUN_14007d180(param_1,'\0',"USE TEMP B-TREE FOR %s","DISTINCT");
  }
  if (local_178 != (uint *)0x0) {
    pcVar23 = "ORDER BY";
    if (0 < (int)uStack_170) {
      pcVar23 = "RIGHT PART OF ORDER BY";
    }
    FUN_14007d180(param_1,'\0',"USE TEMP B-TREE FOR %s",pcVar23);
    FUN_140098a60((longlong)param_1,(longlong)param_2,&local_178,(ulonglong)*puVar18,local_a0);
  }
  FUN_14007a1f0((longlong)local_58,local_108);
  uVar28 = (ulonglong)(0 < *(int *)(param_1 + 6));
LAB_14005fcbf:
  *(uint *)(param_1 + 6) = *(int *)(param_1 + 6) + (uint)(byte)puVar1[99];
  if (local_100 != (int *)0x0) {
    FUN_140055d40((longlong)puVar1,local_100);
  }
  iVar16 = *(int *)(param_1 + 0x23);
  if (iVar16 == 0) {
    uVar7 = 0;
  }
  else {
    plVar12 = (longlong *)param_1[2];
    if (iVar16 < 0) {
      iVar16 = (int)plVar12[0x13] + -1;
    }
    if (*(char *)(*plVar12 + 99) == '\0') {
      puVar17 = (undefined1 *)((longlong)iVar16 * 0x18 + plVar12[0x12]);
    }
    else {
      puVar17 = &DAT_14011eb68;
    }
    uVar7 = *(undefined4 *)(puVar17 + 8);
  }
  *(undefined4 *)(param_1 + 0x23) = uVar7;
  return uVar28;
}

