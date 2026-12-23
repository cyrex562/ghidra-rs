
void FUN_14009ca90(ulonglong *param_1,longlong *param_2,char *param_3,ulonglong param_4,
                  longlong param_5)

{
  char cVar1;
  char *pcVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  ulonglong *puVar7;
  bool bVar8;
  byte bVar9;
  short sVar10;
  int iVar11;
  int iVar12;
  longlong lVar13;
  char *pcVar14;
  undefined7 extraout_var;
  undefined8 uVar15;
  undefined1 (*pauVar16) [16];
  undefined7 extraout_var_00;
  undefined8 *puVar17;
  ulonglong uVar18;
  longlong lVar19;
  int *piVar20;
  ulonglong uVar21;
  longlong *plVar22;
  undefined1 *puVar23;
  ulonglong uVar24;
  byte *pbVar25;
  ulonglong uVar26;
  uint uVar27;
  uint uVar28;
  undefined1 (*pauVar29) [16];
  int iVar30;
  longlong *plVar31;
  int iVar32;
  longlong *plVar33;
  int iVar34;
  undefined4 uVar35;
  int iVar36;
  undefined4 uVar37;
  int iVar38;
  int iVar39;
  longlong lVar40;
  longlong lVar41;
  undefined1 local_168 [8];
  code *local_160;
  code *local_158;
  short local_144;
  undefined4 local_140;
  ulonglong local_138;
  longlong local_130;
  undefined1 (*local_128) [16];
  longlong *local_120;
  double *local_118;
  ulonglong local_110;
  int local_104;
  ulonglong local_100;
  longlong *local_f8;
  ulonglong local_f0;
  byte *local_e8;
  undefined1 (*local_e0) [16];
  longlong *local_d8;
  undefined8 local_d0;
  
  local_d8 = (longlong *)param_1[2];
  local_104 = (int)local_d8[0x13];
  local_100 = param_4;
  if (local_104 < *(int *)((longlong)local_d8 + 0x9c)) {
    lVar13 = (longlong)local_104;
    *(int *)(local_d8 + 0x13) = local_104 + 1;
    lVar19 = local_d8[0x12];
    *(undefined1 *)(lVar19 + lVar13 * 0x18) = 0x11;
    *(undefined1 (*) [16])(lVar19 + 1 + lVar13 * 0x18) = (undefined1  [16])0x0;
    *(undefined8 *)(lVar19 + 0x10 + lVar13 * 0x18) = 0;
    pcVar14 = param_3;
    uVar18 = param_4;
  }
  else {
    pcVar14 = (char *)0x0;
    uVar18 = 0;
    local_104 = FUN_1400535b0((longlong)local_d8,0x11,0,0,0);
  }
  local_118 = *(double **)(param_3 + 0x20);
  plVar31 = (longlong *)param_2[4];
  plVar33 = plVar31 + (longlong)*(int *)((longlong)param_2 + 0x14) * 7;
  plVar22 = *(longlong **)(param_5 + 0x50);
  local_120 = param_2;
  local_f8 = plVar22;
  local_d0 = param_1;
  if ((longlong)*(int *)((longlong)param_2 + 0x14) < 1) {
    local_e8 = (byte *)0x0;
    uVar24 = 0xffffffffffffffff;
    iVar30 = 0;
  }
  else {
    iVar30 = 0;
    uVar24 = 0;
    local_e0 = (undefined1 (*) [16])0x0;
    local_e8 = (byte *)0x0;
    do {
      if (((*plVar22 == 0) && ((*(byte *)((longlong)plVar31 + 0x12) & 2) == 0)) &&
         (pcVar2 = (char *)*plVar31, (pcVar2[4] & 1U) == 0)) {
        local_140 = *(undefined4 *)(param_3 + 0x44);
        local_144 = 3;
        local_160 = FUN_14007bef0;
        local_158 = FUN_14007c060;
        FUN_14007c080((longlong)local_168,(longlong)pcVar2);
        puVar7 = local_d0;
        if (local_144 != 0) {
          uVar18 = 0;
          pcVar14 = FUN_14007fd20(*local_d0,pcVar2,0,(undefined8 *)0x0);
          plVar22 = local_f8;
          local_e8 = (byte *)FUN_140068ef0((longlong *)puVar7,(char *)local_e8,pcVar14);
        }
      }
      if (*(int *)((longlong)plVar31 + 0x1c) == *(int *)(param_3 + 0x44)) {
        if (((*(ushort *)((longlong)plVar31 + 0x14) & 0x82) != 0) &&
           (((((param_3[0x3c] & 8U) == 0 || (-1 < (char)*(ushort *)((longlong)plVar31 + 0x14))) ||
             ((*(uint *)(*plVar31 + 4) & 1) != 0)) && ((plVar31[5] & local_100) == 0)))) {
          uVar27 = *(uint *)(plVar31 + 4);
          lVar19 = (longlong)(int)uVar27;
          if (-1 < lVar19) {
            local_f0 = lVar19 * 3;
            bVar8 = FUN_1400a4840(*plVar31,(ulonglong)
                                           *(byte *)(*(longlong *)
                                                      (*(longlong *)(param_3 + 0x20) + 8) + 0xc +
                                                    lVar19 * 0x18),pcVar14,uVar18);
            if ((int)CONCAT71(extraout_var,bVar8) != 0) {
              uVar26 = 1L << ((byte)uVar27 & 0x3f);
              uVar15 = 0x8000000000000000;
              if (0x3f < uVar27) {
                uVar26 = 0x8000000000000000;
              }
              if ((char)local_e0 == '\0') {
                pcVar14 = (char *)*local_118;
                uVar18 = *(ulonglong *)((longlong)local_118[1] + local_f0 * 8);
                uVar15 = FUN_140005f90(0x11c,(undefined1 (*) [16])"automatic index on %s(%s)",
                                       (double)pcVar14,uVar18);
              }
              plVar22 = local_f8;
              local_e0 = (undefined1 (*) [16])CONCAT71((int7)((ulonglong)uVar15 >> 8),1);
              if ((uVar26 & uVar24) == 0) {
                uVar27 = iVar30 + 1;
                pcVar14 = (char *)(ulonglong)uVar27;
                local_f0 = CONCAT44(local_f0._4_4_,uVar27);
                uVar15 = FUN_1400a63d0(*local_d0,(longlong)local_f8,uVar27);
                pbVar25 = local_e8;
                pauVar29 = local_e0;
                puVar7 = local_d0;
                if ((int)uVar15 != 0) goto joined_r0x00014009d164;
                *(longlong **)(plVar22[7] + (longlong)iVar30 * 8) = plVar31;
                uVar24 = uVar24 | uVar26;
                iVar30 = (int)local_f0;
              }
              else {
              }
            }
          }
        }
      }
      plVar31 = plVar31 + 7;
    } while (plVar31 < plVar33);
    uVar24 = ~uVar24 | 0x8000000000000000;
  }
  *(short *)((longlong)plVar22 + 0x2c) = (short)iVar30;
  *(short *)(plVar22 + 3) = (short)iVar30;
  *(undefined4 *)(plVar22 + 5) = 0x4241;
  uVar24 = uVar24 & *(ulonglong *)(param_3 + 0x58);
  sVar10 = *(short *)((longlong)local_118 + 0x36);
  uVar28 = (uint)sVar10;
  local_138 = (ulonglong)uVar28;
  uVar27 = 0x3f;
  if (sVar10 < 0x3f) {
    uVar27 = uVar28;
  }
  if (0 < (int)uVar28) {
    if (sVar10 < 8) {
      uVar21 = 0;
    }
    else {
      uVar21 = (ulonglong)(uVar27 & 0x38);
      iVar12 = 0;
      iVar34 = 0;
      iVar32 = 0;
      uVar35 = (undefined4)uVar24;
      uVar37 = (undefined4)(uVar24 >> 0x20);
      lVar19 = 2;
      lVar13 = 3;
      lVar40 = 0;
      lVar41 = 1;
      iVar36 = 0;
      iVar11 = 0;
      iVar38 = 0;
      iVar39 = 0;
      uVar26 = uVar21;
      do {
        auVar3._8_4_ = uVar35;
        auVar3._0_8_ = uVar24;
        auVar3._12_4_ = uVar37;
        auVar4._8_4_ = uVar35;
        auVar4._0_8_ = uVar24;
        auVar4._12_4_ = uVar37;
        auVar5._8_4_ = uVar35;
        auVar5._0_8_ = uVar24;
        auVar5._12_4_ = uVar37;
        auVar6._8_4_ = uVar35;
        auVar6._0_8_ = uVar24;
        auVar6._12_4_ = uVar37;
        iVar30 = iVar30 + ((uint)(uVar24 >> lVar40) & 1);
        iVar12 = iVar12 + ((uint)(auVar3._8_8_ >> lVar41) & 1);
        iVar34 = iVar34 + ((uint)(uVar24 >> lVar19) & 1);
        iVar32 = iVar32 + ((uint)(auVar4._8_8_ >> lVar13) & 1);
        iVar36 = iVar36 + ((uint)(uVar24 >> lVar40 + 4) & 1);
        iVar11 = iVar11 + ((uint)(auVar5._8_8_ >> lVar41 + 4) & 1);
        iVar38 = iVar38 + ((uint)(uVar24 >> lVar19 + 4) & 1);
        iVar39 = iVar39 + ((uint)(auVar6._8_8_ >> lVar13 + 4) & 1);
        lVar40 = lVar40 + 8;
        lVar41 = lVar41 + 8;
        lVar19 = lVar19 + 8;
        lVar13 = lVar13 + 8;
        uVar26 = uVar26 - 8;
      } while (uVar26 != 0);
      iVar30 = iVar39 + iVar32 + iVar11 + iVar12 + iVar38 + iVar34 + iVar36 + iVar30;
      if ((uVar27 & 0x38) == uVar27) goto LAB_14009cf01;
    }
    do {
      iVar30 = iVar30 + (uint)((uVar24 >> (uVar21 & 0x3f) & 1) != 0);
      uVar21 = uVar21 + 1;
    } while (uVar27 != uVar21);
  }
LAB_14009cf01:
  iVar12 = 1;
  if ((longlong)*(ulonglong *)(param_3 + 0x58) < 0) {
    iVar12 = uVar28 - 0x3e;
  }
  local_f0 = (ulonglong)(uint)(iVar12 + iVar30);
  sVar10 = (short)(iVar12 + iVar30);
  lVar13 = (longlong)sVar10;
  local_110 = lVar13 * 8;
  lVar19 = lVar13 * 2 + 2;
  local_e0 = (undefined1 (*) [16])
             (longlong)
             (int)(((int)sVar10 + (int)(lVar13 * 2) + (int)lVar19 + 7U & 0xfffffff8) +
                   (int)local_110 + 0x70);
  if (*local_d0 == 0) {
    pauVar16 = (undefined1 (*) [16])FUN_140002c10((longlong)local_e0);
    pauVar29 = local_e0;
  }
  else {
    pauVar16 = (undefined1 (*) [16])FUN_14001cfd0(*local_d0,(ulonglong)local_e0);
    pauVar29 = local_e0;
  }
  local_e0 = pauVar16;
  pbVar25 = local_e8;
  puVar7 = local_d0;
  if (local_e0 == (undefined1 (*) [16])0x0) goto joined_r0x00014009d164;
  uVar26 = 0;
  FUN_1400d1de0(local_e0,0,(ulonglong)pauVar29);
  *(undefined1 (**) [16])local_e0[4] = local_e0 + 7;
  puVar23 = local_e0[7] + local_110;
  *(undefined1 **)local_e0[1] = puVar23;
  *(undefined1 **)(*local_e0 + 8) = puVar23 + lVar19;
  *(undefined1 **)(local_e0[3] + 8) = puVar23 + lVar19 + lVar13 * 2;
  *(short *)local_e0[6] = (short)local_f0;
  *(short *)(local_e0[5] + 0xe) = (short)local_f0 + -1;
  local_f8[4] = (longlong)local_e0;
  *(char **)*local_e0 = "auto-index";
  *(double **)(local_e0[1] + 8) = local_118;
  plVar31 = (longlong *)local_120[4];
  plVar22 = local_d8;
  pauVar16 = local_e0;
  if (plVar31 < plVar33) {
    uVar26 = 0;
    local_110 = 0;
    do {
      if (*(int *)((longlong)plVar31 + 0x1c) == *(int *)(param_3 + 0x44)) {
        if ((*(ushort *)((longlong)plVar31 + 0x14) & 0x82) != 0) {
          if (((param_3[0x3c] & 8U) != 0) && ((char)*(ushort *)((longlong)plVar31 + 0x14) < '\0')) {
            if ((*(uint *)(*plVar31 + 4) & 1) == 0) goto LAB_14009d010;
          }
          if ((plVar31[5] & local_100) == 0) {
            uVar28 = *(uint *)(plVar31 + 4);
            if (-1 < (longlong)(int)uVar28) {
              local_130 = *plVar31;
              bVar8 = FUN_1400a4840(local_130,
                                    (ulonglong)
                                    *(byte *)(*(longlong *)(*(longlong *)(param_3 + 0x20) + 8) + 0xc
                                             + (longlong)(int)uVar28 * 0x18),pauVar29,uVar18);
              plVar22 = local_d8;
              pauVar16 = local_e0;
              if ((int)CONCAT71(extraout_var_00,bVar8) != 0) {
                pauVar29 = (undefined1 (*) [16])(1L << ((byte)uVar28 & 0x3f));
                if (0x3f < uVar28) {
                  pauVar29 = (undefined1 (*) [16])0x8000000000000000;
                }
                if ((local_110 & (ulonglong)pauVar29) == 0) {
                  iVar30 = (int)uVar26;
                  *(short *)(*(longlong *)(*local_e0 + 8) + (longlong)iVar30 * 2) = (short)uVar28;
                  local_128 = pauVar29;
                  puVar17 = (undefined8 *)FUN_140015cd0(local_d0,local_130);
                  pcVar14 = "BINARY";
                  if (puVar17 != (undefined8 *)0x0) {
                    pcVar14 = (char *)*puVar17;
                  }
                  local_110 = local_110 | (ulonglong)local_128;
                  *(char **)(*(longlong *)local_e0[4] + (longlong)iVar30 * 8) = pcVar14;
                  uVar26 = (ulonglong)(iVar30 + 1);
                  plVar22 = local_d8;
                  pauVar16 = local_e0;
                }
              }
            }
          }
        }
      }
LAB_14009d010:
      plVar31 = plVar31 + 7;
    } while (plVar31 < plVar33);
  }
  puVar7 = local_d0;
  pbVar25 = local_e8;
  plVar31 = local_120;
  if (0 < (short)local_138) {
    uVar18 = 0;
    do {
      if ((uVar24 >> (uVar18 & 0x3f) & 1) != 0) {
        iVar30 = (int)uVar26;
        *(short *)(*(longlong *)(*pauVar16 + 8) + (longlong)iVar30 * 2) = (short)uVar18;
        *(char **)(*(longlong *)pauVar16[4] + (longlong)iVar30 * 8) = "BINARY";
        uVar26 = (ulonglong)(iVar30 + 1);
      }
      uVar18 = uVar18 + 1;
    } while (uVar27 != uVar18);
  }
  if (*(longlong *)(param_3 + 0x58) < 0) {
    lVar19 = *(longlong *)(*pauVar16 + 8);
    lVar13 = *(longlong *)pauVar16[4];
    if (0x3f < *(short *)((longlong)local_118 + 0x36)) {
      uVar26 = (ulonglong)(int)uVar26;
      iVar30 = 0x3f;
      do {
        *(short *)(lVar19 + uVar26 * 2) = (short)iVar30;
        *(char **)(lVar13 + uVar26 * 8) = "BINARY";
        uVar26 = uVar26 + 1;
        iVar30 = iVar30 + 1;
      } while (iVar30 < *(short *)((longlong)local_118 + 0x36));
      pauVar16 = local_e0;
    }
  }
  else {
    lVar19 = *(longlong *)(*pauVar16 + 8);
    lVar13 = *(longlong *)pauVar16[4];
  }
  iVar34 = (int)uVar26;
  *(undefined2 *)(lVar19 + (longlong)iVar34 * 2) = 0xffff;
  *(char **)(lVar13 + (longlong)iVar34 * 8) = "BINARY";
  iVar30 = *(int *)((longlong)local_d0 + 0x34);
  *(int *)((longlong)local_d0 + 0x34) = iVar30 + 1;
  *(int *)(param_5 + 8) = iVar30;
  iVar12 = (int)plVar22[0x13];
  lVar19 = (longlong)iVar12;
  if (iVar12 < *(int *)((longlong)plVar22 + 0x9c)) {
    *(int *)(plVar22 + 0x13) = iVar12 + 1;
    lVar13 = plVar22[0x12];
    *(undefined4 *)(lVar13 + lVar19 * 0x18) = 0x72;
    *(int *)(lVar13 + 4 + lVar19 * 0x18) = iVar30;
    *(int *)(lVar13 + 8 + lVar19 * 0x18) = (int)local_f0;
    *(undefined4 *)(lVar13 + 0xc + lVar19 * 0x18) = 0;
    *(undefined8 *)(lVar13 + 0x10 + lVar19 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar22,0x72,iVar30,(int)local_f0,0);
    pauVar16 = local_e0;
  }
  plVar22 = (longlong *)puVar7[2];
  piVar20 = FUN_140074710(puVar7,(longlong)pauVar16);
  if (piVar20 != (int *)0x0) {
    if (*(char *)(*plVar22 + 99) == '\0') {
      lVar19 = plVar22[0x12];
      lVar13 = plVar22[0x13];
      *(undefined1 *)(lVar19 + -0x17 + (longlong)(int)lVar13 * 0x18) = 0xf7;
      *(int **)(lVar19 + -8 + (longlong)(int)lVar13 * 0x18) = piVar20;
    }
    else if ((*(longlong *)(*plVar22 + 0x300) == 0) && (*piVar20 = *piVar20 + -1, *piVar20 == 0)) {
      lVar19 = *(longlong *)(piVar20 + 4);
      if (lVar19 == 0) {
LAB_14009d91d:
        if (DAT_14011ca28 != 0) {
          iVar30 = (*DAT_14011ca60)(piVar20);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar30;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(piVar20);
      }
      else if (*(longlong *)(lVar19 + 0x300) == 0) {
        if (*(int **)(lVar19 + 0x1f0) <= piVar20) goto LAB_14009d91d;
        if (piVar20 < *(int **)(lVar19 + 0x1e0)) {
          if (piVar20 < *(int **)(lVar19 + 0x1e8)) goto LAB_14009d91d;
          *(undefined8 *)piVar20 = *(undefined8 *)(lVar19 + 0x1c8);
          *(int **)(lVar19 + 0x1c8) = piVar20;
        }
        else {
          *(undefined8 *)piVar20 = *(undefined8 *)(lVar19 + 0x1d8);
          *(int **)(lVar19 + 0x1d8) = piVar20;
        }
      }
      else {
        FUN_14001cf80(lVar19,(ulonglong)piVar20);
      }
    }
  }
  lVar13 = (ulonglong)*(byte *)(param_5 + 0x34) * 0x70;
  local_100 = *(longlong *)(*plVar31 + 8) + 8 + lVar13;
  iVar30 = (int)local_d8[0x13];
  lVar19 = (longlong)iVar30;
  if ((*(byte *)(*(longlong *)(*plVar31 + 8) + 0x48 + lVar13) & 0x10) == 0) {
    uVar35 = *(undefined4 *)(param_5 + 4);
    if (*(int *)((longlong)local_d8 + 0x9c) <= iVar30) {
      local_d0 = (ulonglong *)((ulonglong)local_d0._4_4_ << 0x20);
      iVar30 = FUN_1400535b0((longlong)local_d8,0x26,uVar35,0,0);
      goto joined_r0x00014009d4c6;
    }
    *(int *)(local_d8 + 0x13) = iVar30 + 1;
    lVar13 = local_d8[0x12];
    *(undefined4 *)(lVar13 + lVar19 * 0x18) = 0x26;
    *(undefined4 *)(lVar13 + 4 + lVar19 * 0x18) = uVar35;
    *(undefined1 (*) [16])(lVar13 + 8 + lVar19 * 0x18) = (undefined1  [16])0x0;
    local_d0 = (ulonglong *)((ulonglong)local_d0._4_4_ << 0x20);
    if (pbVar25 != (byte *)0x0) goto LAB_14009d4cc;
LAB_14009d3cb:
    iVar12 = -1;
  }
  else {
    uVar35 = *(undefined4 *)(local_100 + 0x34);
    if (iVar30 < *(int *)((longlong)local_d8 + 0x9c)) {
      *(int *)(local_d8 + 0x13) = iVar30 + 1;
      lVar13 = local_d8[0x12];
      *(undefined1 *)(lVar13 + lVar19 * 0x18) = 0x46;
      *(undefined1 (*) [16])(lVar13 + 1 + lVar19 * 0x18) = (undefined1  [16])0x0;
      *(undefined8 *)(lVar13 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      iVar30 = FUN_1400535b0((longlong)local_d8,0x46,0,0,0);
    }
    uVar37 = *(undefined4 *)(local_100 + 0x30);
    iVar12 = (int)local_d8[0x13];
    lVar19 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)local_d8 + 0x9c)) {
      *(int *)(local_d8 + 0x13) = iVar12 + 1;
      lVar13 = local_d8[0x12];
      *(undefined4 *)(lVar13 + lVar19 * 0x18) = 0xd;
      *(undefined4 *)(lVar13 + 4 + lVar19 * 0x18) = uVar35;
      *(undefined4 *)(lVar13 + 8 + lVar19 * 0x18) = 0;
      *(undefined4 *)(lVar13 + 0xc + lVar19 * 0x18) = uVar37;
      *(undefined8 *)(lVar13 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)local_d8,0xd,uVar35,0,uVar37);
    }
    iVar12 = (int)local_d8[0x13];
    if (iVar12 < *(int *)((longlong)local_d8 + 0x9c)) {
      lVar13 = (longlong)iVar12;
      *(int *)(local_d8 + 0x13) = iVar12 + 1;
      lVar19 = local_d8[0x12];
      *(undefined4 *)(lVar19 + lVar13 * 0x18) = 0xe;
      *(undefined4 *)(lVar19 + 4 + lVar13 * 0x18) = uVar35;
      *(undefined1 (*) [16])(lVar19 + 8 + lVar13 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      iVar12 = FUN_1400535b0((longlong)local_d8,0xe,uVar35,0,0);
    }
    local_d0 = (ulonglong *)CONCAT44(local_d0._4_4_,iVar30);
    iVar30 = iVar12;
joined_r0x00014009d4c6:
    if (pbVar25 == (byte *)0x0) goto LAB_14009d3cb;
LAB_14009d4cc:
    iVar12 = *(int *)((longlong)puVar7 + 0x44);
    uVar27 = iVar12 - 1;
    *(uint *)((longlong)puVar7 + 0x44) = uVar27;
    FUN_14007a650(puVar7,pbVar25,(ulonglong)uVar27,0x10);
    *(byte *)((longlong)local_f8 + 0x2a) = *(byte *)((longlong)local_f8 + 0x2a) | 2;
    iVar12 = -iVar12;
  }
  if (*(char *)((longlong)puVar7 + 0x1f) == '\0') {
    iVar32 = (int)puVar7[7] + 1;
    *(int *)(puVar7 + 7) = iVar32;
  }
  else {
    bVar9 = *(char *)((longlong)puVar7 + 0x1f) - 1;
    *(byte *)((longlong)puVar7 + 0x1f) = bVar9;
    iVar32 = *(int *)((longlong)puVar7 + (ulonglong)bVar9 * 4 + 200);
  }
  iVar11 = FUN_14008b730(puVar7,(longlong)local_e0,*(int *)(param_5 + 4),iVar32,0,(uint *)0x0,0,0);
  uVar35 = *(undefined4 *)(param_5 + 8);
  iVar36 = (int)local_d8[0x13];
  lVar19 = (longlong)iVar36;
  if (iVar36 < *(int *)((longlong)local_d8 + 0x9c)) {
    *(int *)(local_d8 + 0x13) = iVar36 + 1;
    lVar13 = local_d8[0x12];
    *(undefined4 *)(lVar13 + lVar19 * 0x18) = 0x88;
    *(undefined4 *)(lVar13 + 4 + lVar19 * 0x18) = uVar35;
    *(int *)(lVar13 + 8 + lVar19 * 0x18) = iVar32;
    *(undefined4 *)(lVar13 + 0xc + lVar19 * 0x18) = 0;
    *(undefined8 *)(lVar13 + 0x10 + lVar19 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)local_d8,0x88,uVar35,iVar32,0);
  }
  iVar36 = (int)local_d8[0x13];
  if (0 < (longlong)iVar36) {
    *(undefined2 *)(local_d8[0x12] + -0x16 + (longlong)iVar36 * 0x18) = 0x10;
  }
  if (local_e8 != (byte *)0x0) {
    plVar31 = (longlong *)local_d8[3];
    if (*(int *)((longlong)plVar31 + 0x44) + (int)plVar31[9] < 0) {
      FUN_14007fcb0(plVar31,(longlong)local_d8,iVar12);
    }
    else {
      *(int *)(plVar31[10] + (longlong)iVar12 * 4) = iVar36;
    }
  }
  pbVar25 = local_e8;
  uVar18 = local_100;
  if ((*(byte *)(local_100 + 0x40) & 0x10) == 0) {
    uVar35 = *(undefined4 *)(param_5 + 4);
    iVar12 = (int)local_d8[0x13];
    lVar19 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)local_d8 + 0x9c)) {
      *(int *)(local_d8 + 0x13) = iVar12 + 1;
      lVar13 = local_d8[0x12];
      *(undefined4 *)(lVar13 + lVar19 * 0x18) = 5;
      *(undefined4 *)(lVar13 + 4 + lVar19 * 0x18) = uVar35;
      *(int *)(lVar13 + 8 + lVar19 * 0x18) = iVar30 + 1;
      *(undefined4 *)(lVar13 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar13 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)local_d8,5,uVar35,iVar30 + 1,0);
    }
    iVar12 = (int)local_d8[0x13];
    pbVar25 = local_e8;
    if (0 < (longlong)iVar12) {
      *(undefined2 *)(local_d8[0x12] + -0x16 + (longlong)iVar12 * 0x18) = 3;
    }
  }
  else {
    if ((int)local_d0 < 0) {
      local_d0 = (ulonglong *)CONCAT44(local_d0._4_4_,(int)local_d8[0x13] + -1);
    }
    if (*(char *)(*local_d8 + 99) == '\0') {
      puVar23 = (undefined1 *)((longlong)(int)local_d0 * 0x18 + local_d8[0x12]);
    }
    else {
      puVar23 = &DAT_14011eb68;
    }
    *(int *)(puVar23 + 8) = iVar11 + iVar34;
    plVar31 = (longlong *)puVar7[2];
    iVar12 = iVar30;
    if (iVar30 < 0) {
      iVar12 = (int)plVar31[0x13] + -1;
    }
    if (*(char *)(*plVar31 + 99) == '\0') {
      pcVar14 = (char *)((longlong)iVar12 * 0x18 + plVar31[0x12]);
    }
    else {
      pcVar14 = &DAT_14011eb68;
    }
    if ((*(char *)(*puVar7 + 99) == '\0') &&
       (iVar12 = (int)plVar31[0x13] - iVar30, iVar12 != 0 && iVar30 <= (int)plVar31[0x13])) {
      iVar34 = *(int *)(param_5 + 4);
      uVar35 = *(undefined4 *)(param_5 + 8);
      iVar36 = *(int *)(local_100 + 0x38);
      do {
        if (*(int *)(pcVar14 + 4) == iVar34) {
          if (*pcVar14 == -0x7b) {
            *pcVar14 = '|';
            *(undefined4 *)(pcVar14 + 4) = uVar35;
          }
          else if (*pcVar14 == '\\') {
            *pcVar14 = 'N';
            *(int *)(pcVar14 + 4) = *(int *)(pcVar14 + 8) + iVar36;
            *(undefined4 *)(pcVar14 + 8) = *(undefined4 *)(pcVar14 + 0xc);
            pcVar14[0xc] = '\0';
            pcVar14[0xd] = '\0';
            pcVar14[0xe] = '\0';
            pcVar14[0xf] = '\0';
          }
        }
        pcVar14 = pcVar14 + 0x18;
        iVar12 = iVar12 + -1;
      } while (iVar12 != 0);
    }
    iVar12 = (int)local_d8[0x13];
    lVar19 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)local_d8 + 0x9c)) {
      *(int *)(local_d8 + 0x13) = iVar12 + 1;
      lVar13 = local_d8[0x12];
      *(undefined8 *)(lVar13 + lVar19 * 0x18) = 0xb;
      *(int *)(lVar13 + 8 + lVar19 * 0x18) = iVar30;
      *(undefined4 *)(lVar13 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar13 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)local_d8,0xb,0,iVar30,0);
    }
    *(byte *)(uVar18 + 0x40) = *(byte *)(uVar18 + 0x40) & 0xef;
    iVar12 = (int)local_d8[0x13];
  }
  cVar1 = *(char *)(*local_d8 + 99);
  if (cVar1 == '\0') {
    iVar34 = iVar12 + -1;
    if (-1 < iVar30) {
      iVar34 = iVar30;
    }
    puVar23 = (undefined1 *)((longlong)iVar34 * 0x18 + local_d8[0x12]);
  }
  else {
    puVar23 = &DAT_14011eb68;
  }
  *(int *)(puVar23 + 8) = iVar12;
  if (iVar32 != 0) {
    bVar9 = *(byte *)((longlong)puVar7 + 0x1f);
    if ((ulonglong)bVar9 < 8) {
      *(byte *)((longlong)puVar7 + 0x1f) = bVar9 + 1;
      *(int *)((longlong)puVar7 + (ulonglong)bVar9 * 4 + 200) = iVar32;
      iVar12 = (int)local_d8[0x13];
    }
  }
  if (cVar1 == '\0') {
    iVar30 = iVar12 + -1;
    if (-1 < local_104) {
      iVar30 = local_104;
    }
    puVar23 = (undefined1 *)((longlong)iVar30 * 0x18 + local_d8[0x12]);
  }
  else {
    puVar23 = &DAT_14011eb68;
  }
  *(int *)(puVar23 + 8) = iVar12;
  pauVar29 = local_e0;
joined_r0x00014009d164:
  local_e0 = pauVar29;
  if (pbVar25 != (byte *)0x0) {
    FUN_14004fd70(*puVar7,(char *)pbVar25);
  }
  return;
}

