
longlong *
FUN_140091ff0(undefined **param_1,uint *param_2,uint *param_3,int *param_4,int *param_5,
             ushort param_6,int param_7)

{
  code *pcVar1;
  code cVar2;
  byte bVar3;
  byte bVar4;
  short sVar5;
  int iVar6;
  undefined8 *puVar7;
  undefined *puVar8;
  bool bVar9;
  ushort uVar10;
  undefined2 uVar11;
  int iVar12;
  int iVar13;
  undefined4 uVar14;
  longlong *plVar15;
  char *pcVar16;
  longlong *plVar17;
  longlong lVar18;
  int *piVar19;
  undefined **ppuVar20;
  byte *pbVar21;
  undefined **ppuVar22;
  code *pcVar23;
  ulonglong uVar24;
  longlong *plVar25;
  uint uVar26;
  char *pcVar27;
  ulonglong uVar28;
  longlong lVar29;
  char cVar30;
  uint uVar31;
  ulonglong uVar32;
  ulonglong uVar33;
  uint *puVar34;
  uint *puVar35;
  undefined1 uVar36;
  char *pcVar37;
  uint *puVar38;
  longlong *plVar39;
  undefined1 (*pauVar40) [16];
  ulonglong uVar41;
  longlong lVar42;
  undefined *puVar43;
  longlong lVar44;
  longlong *local_188;
  code *local_180;
  int *local_178;
  longlong local_170;
  undefined8 local_168;
  undefined4 uStack_160;
  int iStack_15c;
  code *local_158;
  code *pcStack_150;
  code *local_148;
  undefined8 uStack_140;
  undefined1 local_138;
  undefined1 uStack_137;
  byte bStack_136;
  undefined1 uStack_135;
  ushort uStack_134;
  undefined2 uStack_132;
  undefined4 uStack_130;
  uint uStack_12c;
  short local_100;
  int *local_e0;
  int *local_d8;
  int *local_d0;
  uint local_c4;
  code *local_c0;
  undefined1 (*local_b8) [16];
  ulonglong local_b0;
  uint local_a4;
  uint *local_a0;
  code *local_98;
  undefined *local_90;
  uint local_84;
  undefined **local_80;
  int *local_78;
  longlong *local_70;
  uint *local_68;
  undefined **local_60;
  
  ppuVar20 = (undefined **)param_1[2];
  puVar43 = *param_1;
  local_168 = 0;
  uStack_160 = 0;
  iStack_15c = 0;
  local_178 = (int *)0x0;
  if ((param_4 != (int *)0x0) && (*param_4 < 0x40)) {
    local_178 = param_4;
  }
  uVar31 = param_6 & 0x7eff;
  if ((puVar43[0x5c] & 0x10) == 0) {
    uVar31 = (uint)param_6;
  }
  local_a0 = param_2;
  if (0x40 < (int)*param_2) {
    FUN_1400117e0((longlong *)param_1);
    return (longlong *)0x0;
  }
  uVar41 = 1;
  if ((uVar31 & 0x20) == 0) {
    uVar41 = (ulonglong)*param_2;
  }
  iVar13 = (int)uVar41;
  uVar32 = (longlong)(iVar13 * 0x60 + 0x367) & 0xffffffffffffffe0;
  local_d0 = local_178;
  local_68 = param_3;
  local_60 = param_1;
  plVar15 = FUN_14001cfd0((longlong)puVar43,uVar32 + 0x60);
  ppuVar22 = local_60;
  puVar34 = local_68;
  puVar35 = local_a0;
  if (puVar43[99] != '\0') {
    if (plVar15 == (longlong *)0x0) {
      return (longlong *)0x0;
    }
    if (*(longlong *)(puVar43 + 0x300) != 0) {
      FUN_14001cf80((longlong)puVar43,(ulonglong)plVar15);
      return (longlong *)0x0;
    }
    if (plVar15 < *(longlong **)(puVar43 + 0x1f0)) {
      if (*(longlong **)(puVar43 + 0x1e0) <= plVar15) {
        *plVar15 = *(longlong *)(puVar43 + 0x1d8);
        *(longlong **)(puVar43 + 0x1d8) = plVar15;
        return (longlong *)0x0;
      }
      if (*(longlong **)(puVar43 + 0x1e8) <= plVar15) {
        *plVar15 = *(longlong *)(puVar43 + 0x1c8);
        *(longlong **)(puVar43 + 0x1c8) = plVar15;
        return (longlong *)0x0;
      }
    }
    if (DAT_14011ca28 != 0) {
      iVar13 = (*DAT_14011ca60)(plVar15);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar13;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(plVar15);
    return (longlong *)0x0;
  }
  *plVar15 = (longlong)local_60;
  plVar15[1] = (longlong)local_a0;
  plVar15[2] = (longlong)local_d0;
  plVar15[4] = (longlong)local_68;
  plVar15[3] = (longlong)param_5;
  plVar15[5] = -1;
  *(char *)(plVar15 + 8) = (char)uVar41;
  iVar12 = *(int *)((longlong)local_60 + 0x44) + -1;
  *(int *)((longlong)local_60 + 0x44) = iVar12;
  *(int *)(plVar15 + 6) = iVar12;
  *(int *)((longlong)plVar15 + 0x34) = iVar12;
  *(short *)((longlong)plVar15 + 0x3c) = (short)uVar31;
  *(short *)((longlong)plVar15 + 0x3e) = (short)param_7;
  *(undefined4 *)(plVar15 + 7) = *(undefined4 *)(local_60 + 0x17);
  *(undefined8 *)((longlong)plVar15 + 0x41) = 0;
  *(undefined8 *)((longlong)plVar15 + 0x49) = 0;
  *(undefined8 *)((longlong)plVar15 + 0x51) = 0;
  *(undefined8 *)((longlong)plVar15 + 0x59) = 0;
  plVar15[0xc] = 0;
  plVar15[0xd] = 0;
  local_b8 = (undefined1 (*) [16])(plVar15 + 0x6c);
  local_c4 = uVar31;
  local_a4 = uVar31 & 0x20;
  local_84 = uVar31;
  local_80 = ppuVar20;
  FUN_1400d1de0(local_b8,0,(longlong)iVar13 * 0x60 + 0x60);
  local_180 = (code *)(plVar15 + 0xe);
  local_170 = (longlong)plVar15 + uVar32;
  *(ulonglong *)((longlong)plVar15 + uVar32 + 0x38) = (longlong)plVar15 + uVar32 + 0x48;
  *(undefined2 *)((longlong)plVar15 + uVar32 + 0x2c) = 0;
  *(undefined2 *)((longlong)plVar15 + uVar32 + 0x30) = 3;
  *(undefined4 *)((longlong)plVar15 + uVar32 + 0x28) = 0;
  *(undefined4 *)((longlong)plVar15 + 0x25c) = 0;
  plVar15[0xe] = (longlong)plVar15;
  *(undefined1 *)((longlong)plVar15 + 0x81) = 0;
  plVar15[0xf] = 0;
  *(undefined8 *)((longlong)plVar15 + 0x84) = 0x800000000;
  plVar15[0x12] = (longlong)(plVar15 + 0x13);
  local_188 = plVar15;
  local_98 = local_180;
  FUN_14009bc60((undefined8 *)local_180,(char *)puVar34,',');
  puVar34 = local_a0;
  local_b0 = uVar41;
  local_90 = puVar43;
  local_70 = plVar15;
  if (iVar13 == 0) {
    if (local_d0 != (int *)0x0) {
      *(char *)((longlong)plVar15 + 0x41) = (char)*local_d0;
      ppuVar22 = local_60;
    }
    if ((local_84 & 0x100) != 0) {
      *(undefined1 *)((longlong)plVar15 + 0x43) = 1;
    }
    pcVar37 = "SCAN CONSTANT ROW";
    pcVar27 = (char *)0x0;
    FUN_14007d180(ppuVar22,'\0',"SCAN CONSTANT ROW",param_4);
  }
  else {
    local_68 = puVar35 + 2;
    lVar42 = 0;
    puVar34 = puVar35;
    puVar35 = local_68;
    do {
      uVar31 = puVar35[lVar42 * 0x1c + 0x11];
      iVar13 = *(int *)((longlong)plVar15 + 0x25c);
      uVar26 = iVar13 + 1;
      pcVar27 = (char *)(ulonglong)uVar26;
      *(uint *)((longlong)plVar15 + 0x25c) = uVar26;
      *(uint *)((longlong)plVar15 + (longlong)iVar13 * 4 + 0x260) = uVar31;
      pcVar37 = (char *)puVar35;
      if ((puVar35[lVar42 * 0x1c + 0x10] & 4) != 0) {
        piVar19 = *(int **)(puVar35 + lVar42 * 0x1c + 0x18);
        if (piVar19 != (int *)0x0) {
          if (0 < *piVar19) {
            local_e0 = piVar19 + 2;
            param_4 = (int *)0x0;
            uVar41 = 0;
            pcVar23 = *(code **)(puVar35 + lVar42 * 0x1c + 8);
            do {
              iVar13 = (int)uVar41;
              if (*(short *)(pcVar23 + 0x36) <= iVar13) {
LAB_14009227e:
                pcVar27 = "too many arguments on %s() - max %d";
                FUN_1400117e0((longlong *)local_60);
                pcVar37 = (char *)local_68;
                break;
              }
              pbVar21 = (byte *)(*(longlong *)(pcVar23 + 8) + (longlong)iVar13 * 0x18 + 0x12);
              lVar44 = 0;
              while ((*pbVar21 & 2) == 0) {
                lVar44 = lVar44 + -1;
                pbVar21 = pbVar21 + 0x18;
                if ((longlong)iVar13 - (longlong)(int)*(short *)(pcVar23 + 0x36) == lVar44)
                goto LAB_14009227e;
              }
              local_d8 = piVar19;
              local_c0 = pcVar23;
              local_78 = param_4;
              pcVar16 = (char *)FUN_14001cfd0((longlong)*local_60,0x48);
              ppuVar20 = local_60;
              pcVar27 = (char *)local_c0;
              pcVar37 = (char *)local_68;
              if (pcVar16 == (char *)0x0) break;
              pcVar16[0] = '\0';
              pcVar16[1] = '\0';
              pcVar16[2] = '\0';
              pcVar16[3] = '\0';
              pcVar16[4] = '\0';
              pcVar16[5] = '\0';
              pcVar16[6] = '\0';
              pcVar16[7] = '\0';
              pcVar16[8] = '\0';
              pcVar16[9] = '\0';
              pcVar16[10] = '\0';
              pcVar16[0xb] = '\0';
              pcVar16[0xc] = '\0';
              pcVar16[0xd] = '\0';
              pcVar16[0xe] = '\0';
              pcVar16[0xf] = '\0';
              pcVar16[0x30] = '\0';
              pcVar16[0x31] = '\0';
              pcVar16[0x32] = '\0';
              pcVar16[0x33] = '\0';
              pcVar16[0x34] = '\0';
              pcVar16[0x35] = '\0';
              pcVar16[0x36] = '\0';
              pcVar16[0x37] = '\0';
              pcVar16[0x38] = '\0';
              pcVar16[0x39] = '\0';
              pcVar16[0x3a] = '\0';
              pcVar16[0x3b] = '\0';
              pcVar16[0x3c] = '\0';
              pcVar16[0x3d] = '\0';
              pcVar16[0x3e] = '\0';
              pcVar16[0x3f] = '\0';
              pcVar16[0x20] = '\0';
              pcVar16[0x21] = '\0';
              pcVar16[0x22] = '\0';
              pcVar16[0x23] = '\0';
              pcVar16[0x24] = '\0';
              pcVar16[0x25] = '\0';
              pcVar16[0x26] = '\0';
              pcVar16[0x27] = '\0';
              pcVar16[0x28] = '\0';
              pcVar16[0x29] = '\0';
              pcVar16[0x2a] = '\0';
              pcVar16[0x2b] = '\0';
              pcVar16[0x2c] = '\0';
              pcVar16[0x2d] = '\0';
              pcVar16[0x2e] = '\0';
              pcVar16[0x2f] = '\0';
              pcVar16[0x10] = '\0';
              pcVar16[0x11] = '\0';
              pcVar16[0x12] = '\0';
              pcVar16[0x13] = '\0';
              pcVar16[0x14] = '\0';
              pcVar16[0x15] = '\0';
              pcVar16[0x16] = '\0';
              pcVar16[0x17] = '\0';
              pcVar16[0x18] = '\0';
              pcVar16[0x19] = '\0';
              pcVar16[0x1a] = '\0';
              pcVar16[0x1b] = '\0';
              pcVar16[0x1c] = '\0';
              pcVar16[0x1d] = '\0';
              pcVar16[0x1e] = '\0';
              pcVar16[0x1f] = '\0';
              pcVar16[0x40] = '\0';
              pcVar16[0x41] = '\0';
              pcVar16[0x42] = '\0';
              pcVar16[0x43] = '\0';
              pcVar16[0x44] = '\0';
              pcVar16[0x45] = '\0';
              pcVar16[0x46] = '\0';
              pcVar16[0x47] = '\0';
              *pcVar16 = -0x5a;
              pcVar16[0x32] = -1;
              pcVar16[0x33] = -1;
              pcVar16[0x28] = '\x01';
              pcVar16[0x29] = '\0';
              pcVar16[0x2a] = '\0';
              pcVar16[0x2b] = '\0';
              *(uint *)(pcVar16 + 0x2c) = puVar35[lVar42 * 0x1c + 0x11];
              lVar44 = (uVar41 & 0xffffffff) - lVar44;
              *(short *)(pcVar16 + 0x30) = (short)lVar44;
              *(code **)(pcVar16 + 0x40) = local_c0;
              if (*(char **)(local_e0 + (longlong)local_78 * 8) == (char *)0x0) {
                pcVar27 = (char *)0x0;
              }
              else {
                pcVar27 = FUN_14007fd20((longlong)*local_60,
                                        *(char **)(local_e0 + (longlong)local_78 * 8),0,
                                        (undefined8 *)0x0);
              }
              pcVar37 = (char *)FUN_14001cfd0((longlong)*ppuVar20,0x48);
              ppuVar20 = local_60;
              if (pcVar37 == (char *)0x0) {
                if (pcVar27 != (char *)0x0) {
                  FUN_14004fd70((longlong)*local_60,pcVar27);
                }
              }
              else {
                pcVar37[0] = '\0';
                pcVar37[1] = '\0';
                pcVar37[2] = '\0';
                pcVar37[3] = '\0';
                pcVar37[4] = '\0';
                pcVar37[5] = '\0';
                pcVar37[6] = '\0';
                pcVar37[7] = '\0';
                pcVar37[8] = '\0';
                pcVar37[9] = '\0';
                pcVar37[10] = '\0';
                pcVar37[0xb] = '\0';
                pcVar37[0xc] = '\0';
                pcVar37[0xd] = '\0';
                pcVar37[0xe] = '\0';
                pcVar37[0xf] = '\0';
                pcVar37[0x30] = '\0';
                pcVar37[0x31] = '\0';
                pcVar37[0x32] = '\0';
                pcVar37[0x33] = '\0';
                pcVar37[0x34] = '\0';
                pcVar37[0x35] = '\0';
                pcVar37[0x36] = '\0';
                pcVar37[0x37] = '\0';
                pcVar37[0x38] = '\0';
                pcVar37[0x39] = '\0';
                pcVar37[0x3a] = '\0';
                pcVar37[0x3b] = '\0';
                pcVar37[0x3c] = '\0';
                pcVar37[0x3d] = '\0';
                pcVar37[0x3e] = '\0';
                pcVar37[0x3f] = '\0';
                pcVar37[0x20] = '\0';
                pcVar37[0x21] = '\0';
                pcVar37[0x22] = '\0';
                pcVar37[0x23] = '\0';
                pcVar37[0x24] = '\0';
                pcVar37[0x25] = '\0';
                pcVar37[0x26] = '\0';
                pcVar37[0x27] = '\0';
                pcVar37[0x28] = '\0';
                pcVar37[0x29] = '\0';
                pcVar37[0x2a] = '\0';
                pcVar37[0x2b] = '\0';
                pcVar37[0x2c] = '\0';
                pcVar37[0x2d] = '\0';
                pcVar37[0x2e] = '\0';
                pcVar37[0x2f] = '\0';
                pcVar37[0x10] = '\0';
                pcVar37[0x11] = '\0';
                pcVar37[0x12] = '\0';
                pcVar37[0x13] = '\0';
                pcVar37[0x14] = '\0';
                pcVar37[0x15] = '\0';
                pcVar37[0x16] = '\0';
                pcVar37[0x17] = '\0';
                pcVar37[0x18] = '\0';
                pcVar37[0x19] = '\0';
                pcVar37[0x1a] = '\0';
                pcVar37[0x1b] = '\0';
                pcVar37[0x1c] = '\0';
                pcVar37[0x1d] = '\0';
                pcVar37[0x1e] = '\0';
                pcVar37[0x1f] = '\0';
                pcVar37[0x40] = '\0';
                pcVar37[0x41] = '\0';
                pcVar37[0x42] = '\0';
                pcVar37[0x43] = '\0';
                pcVar37[0x44] = '\0';
                pcVar37[0x45] = '\0';
                pcVar37[0x46] = '\0';
                pcVar37[0x47] = '\0';
                *pcVar37 = -0x53;
                pcVar37[0x32] = -1;
                pcVar37[0x33] = -1;
                if (pcVar27 != (char *)0x0) {
                  *(char **)(pcVar37 + 0x10) = pcVar27;
                  *(uint *)(pcVar37 + 4) = *(uint *)(pcVar27 + 4) & 0x200104;
                }
                FUN_1400bf660((longlong)pcVar37);
                ppuVar20 = local_60;
                if (*(int *)(*local_60 + 0x94) < *(int *)(pcVar37 + 0x28)) {
                  FUN_1400117e0((longlong *)local_60);
                }
              }
              pcVar27 = (char *)FUN_14005c270((longlong *)ppuVar20,0x35,pcVar16,pcVar37);
              if ((puVar35[lVar42 * 0x1c + 0xf] & 8) != 0) {
                FUN_140089db0(pcVar27,puVar35[lVar42 * 0x1c + 0x11]);
              }
              uVar41 = lVar44 + 1;
              FUN_1400a15c0((undefined8 *)local_98,pcVar27,1);
              param_4 = (int *)((longlong)local_78 + 1);
              puVar34 = local_a0;
              pcVar37 = (char *)local_68;
              piVar19 = local_d8;
              pcVar23 = local_c0;
              plVar15 = local_70;
            } while ((longlong)param_4 < (longlong)*local_d8);
          }
        }
      }
      lVar42 = lVar42 + 1;
      puVar35 = (uint *)pcVar37;
    } while (lVar42 < (int)*puVar34);
  }
  pcVar23 = local_98;
  if (0 < *(int *)((longlong)plVar15 + 0x84)) {
    uVar31 = *(int *)((longlong)plVar15 + 0x84) + 1;
    do {
      pcVar37 = (char *)(ulonglong)(uVar31 - 2);
      pcVar27 = (char *)pcVar23;
      FUN_1400a1890((longlong)puVar34,(longlong *)pcVar23,uVar31 - 2);
      uVar31 = uVar31 - 1;
    } while (1 < uVar31);
  }
  puVar43 = local_90;
  ppuVar20 = local_60;
  if (local_90[99] != '\0') goto LAB_14009260c;
  if (0 < *(int *)((longlong)plVar15 + 0x84)) {
    lVar42 = 0;
    lVar44 = 0;
    pcVar23 = local_98;
    do {
      lVar29 = *(longlong *)(pcVar23 + 0x20);
      if (((*(byte *)(lVar29 + 0x12 + lVar42) & 2) == 0) &&
         (*(longlong *)(lVar29 + 0x30 + lVar42) == 0)) {
        if ((int)local_b0 != 0) {
          pcVar27 = *(char **)(lVar29 + lVar42);
          local_138 = 0;
          uStack_137 = 0;
          bStack_136 = 0;
          uStack_135 = 0;
          uStack_132 = 0;
          uStack_130 = 0;
          uStack_12c = 0;
          local_158 = (code *)0x0;
          uStack_140 = 0;
          uStack_134 = 1;
          pcStack_150 = FUN_1400a44b0;
          local_148 = FUN_14007c060;
          if (((code *)pcVar27 != (code *)0x0) &&
             (FUN_14007c080((longlong)&local_158,(longlong)pcVar27), uStack_134 == 0))
          goto LAB_1400926b0;
        }
        pcVar27 = *(char **)(lVar29 + lVar42);
        pcVar37 = (char *)(ulonglong)*(uint *)((longlong)local_70 + 0x34);
        param_4 = (int *)0x10;
        FUN_14007a650((ulonglong *)local_60,(byte *)pcVar27,(ulonglong)pcVar37,0x10);
        pbVar21 = (byte *)(lVar29 + 0x12 + lVar42);
        *pbVar21 = *pbVar21 | 4;
      }
LAB_1400926b0:
      lVar44 = lVar44 + 1;
      lVar42 = lVar42 + 0x38;
      pcVar23 = local_180;
    } while (lVar44 < *(int *)(local_180 + 0x14));
  }
  if ((local_84 & 0x100) != 0) {
    if (*local_a0 == 1) {
      uVar31 = local_a0[0x13];
      if (0 < (longlong)*param_5) {
        pcVar27 = (char *)(param_5 + 2);
        pcVar37 = (char *)0x0;
        do {
          for (param_4 = *(int **)(pcVar27 + (longlong)pcVar37 * 0x20); param_4 != (int *)0x0;
              param_4 = *(int **)(*(longlong *)(param_4 + 8) + 8)) {
            while( true ) {
              if ((param_4[1] & 0x41000U) == 0) {
                if (((((char)*param_4 != -0x58) && ((char)*param_4 != -0x5a)) ||
                    (param_4[0xb] != uVar31)) || (-1 < (short)param_4[0xc])) goto LAB_140092780;
                goto LAB_1400927f8;
              }
              if ((param_4[1] & 0x40000U) != 0) break;
              param_4 = *(int **)(param_4 + 4);
              if (param_4 == (int *)0x0) goto LAB_140092780;
            }
          }
LAB_140092780:
          pcVar37 = (char *)((longlong)pcVar37 + 1);
        } while ((uint *)pcVar37 != (uint *)(longlong)*param_5);
      }
      lVar42 = *(longlong *)(*(longlong *)(local_a0 + 10) + 0x10);
      if (lVar42 != 0) {
        local_68 = (uint *)(param_5 + 2);
        pcVar23 = local_98;
        do {
          if ((*(char *)(lVar42 + 0x62) != '\0') && (*(longlong *)(lVar42 + 0x48) == 0)) {
            if (*(short *)(lVar42 + 0x5e) == 0) {
              uVar41 = 0;
            }
            else {
              uVar41 = 0;
              do {
                local_148 = (code *)0x0;
                uStack_140 = 0;
                local_138 = 0;
                uStack_134 = 2;
                uStack_132 = 0;
                uStack_130 = 0;
                uStack_137 = 1;
                bStack_136 = 1;
                sVar5 = *(short *)(*(longlong *)(lVar42 + 8) + uVar41 * 2);
                lVar44 = (longlong)sVar5;
                local_158 = pcVar23;
                pcStack_150 = pcVar23;
                uStack_12c = uVar31;
                if (lVar44 != -2) {
                  pcVar27 = *(char **)(lVar42 + 0x18);
                  local_100 = -1;
                  if (sVar5 != *(short *)(pcVar27 + 0x34)) {
                    if (-1 < sVar5) {
                      pcVar1 = (code *)(pcVar27 + 8);
                      pcVar27 = (char *)(lVar44 * 3);
                      local_138 = *(undefined1 *)(*(longlong *)pcVar1 + 0xc + lVar44 * 0x18);
                      local_148 = *(code **)(*(longlong *)(lVar42 + 0x40) + uVar41 * 8);
                    }
                    local_100 = sVar5;
                  }
                  plVar15 = FUN_1400a44d0(&local_158,pcVar27,(byte *)pcVar37,(ulonglong)param_4);
                  if (plVar15 != (longlong *)0x0) goto LAB_140092912;
LAB_14009298f:
                  iVar13 = *param_5;
                  if (0 < iVar13) {
                    lVar44 = *(longlong *)(*(longlong *)(lVar42 + 0x40) + uVar41 * 8);
                    lVar29 = 0;
LAB_1400929d0:
                    pcVar27 = *(char **)(local_68 + lVar29 * 8);
                    if ((code *)pcVar27 != (code *)0x0) {
                      pcVar23 = (code *)pcVar27;
                      do {
                        uVar26 = *(uint *)(pcVar23 + 4);
                        pcVar37 = (char *)(ulonglong)uVar26;
                        if ((uVar26 & 0x41000) == 0) {
                          cVar2 = *pcVar23;
                          pcVar37 = (char *)(ulonglong)(byte)cVar2;
                          if ((cVar2 == (code)0xa8) || (cVar2 == (code)0xa6)) {
                            pcVar37 = (char *)(ulonglong)*(ushort *)(pcVar23 + 0x30);
                            param_4 = *(int **)(lVar42 + 8);
                            if ((*(ushort *)(pcVar23 + 0x30) ==
                                 *(ushort *)((longlong)param_4 + uVar41 * 2)) &&
                               (*(uint *)(pcVar23 + 0x2c) == uVar31)) {
                              plVar15 = FUN_140055ee0((ulonglong *)local_60,(byte *)pcVar27);
                              if (plVar15 == (longlong *)0x0) {
                                plVar15 = *(longlong **)(*local_60 + 0x10);
                              }
                              lVar18 = 0;
                              goto LAB_140092a92;
                            }
                          }
                          break;
                        }
                        if ((uVar26 & 0x40000) == 0) {
                          pcVar23 = pcVar23 + 0x10;
                        }
                        else {
                          pcVar23 = (code *)(*(longlong *)(pcVar23 + 0x20) + 8);
                        }
                        pcVar23 = *(code **)pcVar23;
                      } while (pcVar23 != (code *)0x0);
                    }
                    goto LAB_1400929c0;
                  }
                  break;
                }
                uStack_140 = *(undefined8 *)(*(longlong *)(lVar42 + 0x50) + 8 + uVar41 * 0x20);
                local_148 = *(code **)(*(longlong *)(lVar42 + 0x40) + uVar41 * 8);
                local_100 = -2;
                plVar15 = (longlong *)
                          FUN_1400a4810(&local_158,pcVar27,(byte *)pcVar37,(ulonglong)param_4);
                if (plVar15 == (longlong *)0x0) goto LAB_14009298f;
LAB_140092912:
                plVar25 = (longlong *)0x0;
                do {
                  if (plVar15[5] == 0) {
                    if ((*(byte *)((longlong)plVar15 + 0x14) & 2) != 0) goto LAB_140092899;
                    if (plVar25 == (longlong *)0x0) {
                      plVar25 = plVar15;
                    }
                  }
                  plVar15 = FUN_1400a44d0(&local_158,pcVar27,(byte *)pcVar37,(ulonglong)param_4);
                } while (plVar15 != (longlong *)0x0);
                if (plVar25 == (longlong *)0x0) goto LAB_14009298f;
LAB_140092899:
                uVar41 = uVar41 + 1;
              } while (uVar41 < *(ushort *)(lVar42 + 0x5e));
            }
LAB_140092855:
            if ((uint)uVar41 == (uint)*(ushort *)(lVar42 + 0x5e)) goto LAB_1400927f8;
          }
          lVar42 = *(longlong *)(lVar42 + 0x28);
        } while (lVar42 != 0);
      }
    }
    if (local_d0 == (int *)0x0) {
      *(byte *)((longlong)local_70 + 0x3c) = *(byte *)((longlong)local_70 + 0x3c) | 0x80;
      local_70[2] = (longlong)param_5;
    }
  }
LAB_140092b13:
  lVar42 = local_170;
  plVar25 = local_188;
  if (((int)local_b0 == 1) && ((*(byte *)((longlong)local_188 + 0x3c) & 0x20) == 0)) {
    lVar44 = local_188[1];
    lVar29 = *(longlong *)(lVar44 + 0x28);
    if ((*(char *)(lVar29 + 0x3f) == '\x01') || ((*(byte *)(lVar44 + 0x48) & 2) != 0))
    goto LAB_140092dc7;
    uStack_12c = *(uint *)(lVar44 + 0x4c);
    local_158 = (code *)(local_188 + 0xe);
    *(undefined4 *)(local_170 + 0x28) = 0;
    *(undefined2 *)(local_170 + 0x2e) = 0;
    local_148 = (code *)0x0;
    uStack_140 = 0;
    local_138 = 0;
    uStack_134 = 0x82;
    uStack_132 = 0;
    uStack_130 = 0;
    local_68 = (uint *)CONCAT44(local_68._4_4_,uStack_12c);
    uStack_137 = 1;
    bStack_136 = 1;
    local_100 = -1;
    pcStack_150 = local_158;
    plVar17 = FUN_1400a44d0(&local_158,pcVar27,(byte *)pcVar37,(ulonglong)param_4);
    plVar15 = local_70;
    if (plVar17 != (longlong *)0x0) {
      do {
        if (plVar17[5] == 0) {
          *(undefined4 *)(lVar42 + 0x28) = 0x1101;
          **(undefined8 **)(lVar42 + 0x38) = plVar17;
          *(undefined2 *)(lVar42 + 0x2c) = 1;
          *(undefined2 *)(lVar42 + 0x18) = 1;
          uVar11 = 0x21;
          goto LAB_140092d53;
        }
        plVar17 = FUN_1400a44d0(&local_158,pcVar27,(byte *)pcVar37,(ulonglong)param_4);
      } while (plVar17 != (longlong *)0x0);
    }
    lVar29 = *(longlong *)(lVar29 + 0x10);
    if (lVar29 != 0) {
LAB_140092c15:
      if (((*(char *)(lVar29 + 0x62) == '\0') || (*(longlong *)(lVar29 + 0x48) != 0)) ||
         (3 < *(ushort *)(lVar29 + 0x5e))) goto LAB_140092c08;
      if (*(ushort *)(lVar29 + 0x5e) == 0) {
        uVar31 = 0;
      }
      else {
        uStack_134 = (ushort)((*(byte *)(lVar29 + 100) & 8) >> 3) << 7 | 2;
        uVar10 = uStack_134;
        uVar41 = 0;
        do {
          local_158 = (code *)(plVar25 + 0xe);
          local_148 = (code *)0x0;
          uStack_140 = 0;
          local_138 = 0;
          uStack_132 = 0;
          uStack_130 = 0;
          uStack_12c = (uint)local_68;
          uStack_137 = 1;
          bStack_136 = 1;
          sVar5 = *(short *)(*(longlong *)(lVar29 + 8) + uVar41 * 2);
          lVar18 = (longlong)sVar5;
          pcStack_150 = local_158;
          uStack_134 = uVar10;
          if (lVar18 != -2) {
            pcVar27 = *(char **)(lVar29 + 0x18);
            local_100 = -1;
            if (sVar5 == *(short *)(pcVar27 + 0x34)) goto LAB_140092cf4;
            if (-1 < sVar5) {
              pcVar23 = (code *)(pcVar27 + 8);
              pcVar27 = (char *)(lVar18 * 3);
              local_138 = *(undefined1 *)(*(longlong *)pcVar23 + 0xc + lVar18 * 0x18);
              local_148 = *(code **)(*(longlong *)(lVar29 + 0x40) + uVar41 * 8);
            }
            local_100 = sVar5;
            goto LAB_140092cf4;
          }
          uStack_140 = *(undefined8 *)(*(longlong *)(lVar29 + 0x50) + 8 + uVar41 * 0x20);
          local_148 = *(code **)(*(longlong *)(lVar29 + 0x40) + uVar41 * 8);
          local_100 = -2;
          plVar15 = (longlong *)FUN_1400a4810(&local_158,pcVar27,(byte *)pcVar37,(ulonglong)param_4)
          ;
          while( true ) {
            if (plVar15 == (longlong *)0x0) goto LAB_140092bf4;
            if (plVar15[5] == 0) break;
LAB_140092cf4:
            plVar15 = FUN_1400a44d0(&local_158,pcVar27,(byte *)pcVar37,(ulonglong)param_4);
          }
          *(longlong **)(*(longlong *)(lVar42 + 0x38) + uVar41 * 8) = plVar15;
          uVar41 = uVar41 + 1;
        } while (uVar41 < *(ushort *)(lVar29 + 0x5e));
LAB_140092bf4:
        uVar31 = (uint)uVar41;
        plVar15 = local_70;
      }
      if (uVar31 != *(ushort *)(lVar29 + 0x5e)) goto LAB_140092c08;
      *(undefined4 *)(lVar42 + 0x28) = 0x1201;
      if (((*(byte *)(lVar29 + 100) & 0x20) != 0) ||
         ((*(ulonglong *)(lVar44 + 0x60) & *(ulonglong *)(lVar29 + 0x68)) == 0)) {
        *(undefined4 *)(lVar42 + 0x28) = 0x1241;
      }
      *(short *)(lVar42 + 0x2c) = (short)uVar31;
      *(short *)(lVar42 + 0x18) = (short)uVar31;
      *(longlong *)(lVar42 + 0x20) = lVar29;
      uVar11 = 0x27;
LAB_140092d53:
      *(undefined2 *)(lVar42 + 0x14) = uVar11;
    }
LAB_140092d58:
    uVar31 = *(uint *)(lVar42 + 0x28);
    if (uVar31 == 0) goto LAB_140092dc7;
    *(undefined2 *)(lVar42 + 0x16) = 1;
    plVar25[0x76] = lVar42;
    *(undefined8 *)(lVar42 + 8) = 1;
    *(uint *)((longlong)plVar25 + 0x364) = (uint)local_68;
    *(undefined2 *)(plVar25 + 9) = 1;
    if ((undefined1 *)plVar25[2] != (undefined1 *)0x0) {
      *(undefined1 *)((longlong)plVar25 + 0x41) = *(undefined1 *)plVar25[2];
    }
    if ((*(byte *)((longlong)plVar25 + 0x3d) & 1) != 0) {
      *(undefined1 *)((longlong)plVar25 + 0x43) = 1;
    }
    if (1 < bStack_136) {
      *(uint *)(lVar42 + 0x28) = uVar31 | 0x200000;
    }
    puVar43 = local_90;
    ppuVar20 = local_60;
LAB_140092ff9:
    if (plVar15[2] == 0) goto LAB_140093001;
  }
  else {
LAB_140092dc7:
    lVar44 = local_170;
    plVar15 = local_188;
    lVar42 = local_188[1];
    bVar4 = *(byte *)(local_188 + 8);
    local_78 = *(int **)*local_188;
    *(longlong *)(local_170 + 0x38) = local_170 + 0x48;
    *(undefined2 *)(local_170 + 0x2c) = 0;
    *(undefined2 *)(local_170 + 0x30) = 3;
    *(undefined4 *)(local_170 + 0x28) = 0;
    iStack_15c = 20000;
    if ((ulonglong)bVar4 != 0) {
      uVar41 = lVar42 + (ulonglong)bVar4 * 0x70 + 8;
      uVar32 = lVar42 + 8;
      puVar35 = (uint *)0x0;
      cVar30 = '\0';
      do {
        *(char *)(lVar44 + 0x10) = cVar30;
        iStack_15c = iStack_15c + 1000;
        uVar31 = *(uint *)((longlong)plVar15 + 0x25c);
        if (0 < (int)uVar31) {
          uVar24 = 0;
          do {
            if (*(int *)((longlong)plVar15 + uVar24 * 4 + 0x260) == *(int *)(uVar32 + 0x44)) {
              lVar42 = 1L << ((byte)uVar24 & 0x3f);
              goto LAB_140092e98;
            }
            uVar24 = uVar24 + 1;
          } while (uVar31 != uVar24);
        }
        lVar42 = 0;
LAB_140092e98:
        *(longlong *)(lVar44 + 8) = lVar42;
        puVar34 = puVar35;
        if ((*(byte *)(uVar32 + 0x3c) & 10) == 0) {
          puVar34 = (uint *)0x0;
        }
        local_68 = puVar35;
        if (*(char *)(*(longlong *)(uVar32 + 0x20) + 0x3f) == '\x01') {
          if (uVar32 + 0x70 < uVar41) {
            puVar35 = (uint *)0x0;
            uVar24 = uVar32;
            uVar33 = uVar32 + 0x70;
            do {
              if ((puVar35 == (uint *)0x0) && ((*(byte *)(uVar24 + 0xac) & 10) == 0)) {
                puVar35 = (uint *)0x0;
              }
              else if (0 < (int)uVar31) {
                uVar28 = 0;
                do {
                  if (*(int *)((longlong)plVar15 + uVar28 * 4 + 0x260) == *(int *)(uVar24 + 0xb4)) {
                    puVar35 = (uint *)((ulonglong)puVar35 | 1L << (uVar28 & 0x3f));
                    break;
                  }
                  uVar28 = uVar28 + 1;
                } while (uVar31 != uVar28);
              }
              uVar28 = uVar33 + 0x70;
              uVar24 = uVar33;
              uVar33 = uVar28;
            } while (uVar28 < uVar41);
          }
          else {
            puVar35 = (uint *)0x0;
          }
          pcVar37 = (char *)puVar35;
          iVar13 = FUN_1400a4900((longlong *)&local_188,(ulonglong)puVar34,(ulonglong)puVar35);
          puVar38 = (uint *)pcVar37;
          if (iVar13 == 0) goto LAB_140092f4b;
LAB_140092f64:
          puVar35 = (uint *)((ulonglong)local_68 | *(ulonglong *)(lVar44 + 8));
          if (iVar13 != 0x65) {
            if (iVar13 == 0) goto LAB_140092f8c;
            FUN_1400a62f0((longlong)local_78,lVar44);
            plVar15 = local_70;
            goto LAB_1400930da;
          }
          FUN_140005f90(0x1c,(undefined1 (*) [16])"abbreviated query algorithm search",
                        (double)pcVar37,param_4);
        }
        else {
          iVar13 = FUN_1400a5120((longlong *)&local_188,(ulonglong)puVar34);
          puVar38 = (uint *)pcVar37;
          puVar35 = (uint *)0x0;
          if (iVar13 != 0) goto LAB_140092f64;
LAB_140092f4b:
          pcVar37 = (char *)puVar35;
          if (local_180[0x11] != (code)0x0) {
            uVar24 = FUN_1400a5b50((longlong *)&local_188,(ulonglong)puVar34,(ulonglong)pcVar37);
            iVar13 = (int)uVar24;
            goto LAB_140092f64;
          }
          puVar35 = (uint *)((ulonglong)local_68 | *(ulonglong *)(lVar44 + 8));
          pcVar37 = (char *)puVar38;
LAB_140092f8c:
          if (*(char *)((longlong)local_78 + 99) != '\0') break;
        }
        cVar30 = cVar30 + '\x01';
        uVar32 = uVar32 + 0x70;
      } while (uVar32 < uVar41);
    }
    FUN_1400a62f0((longlong)local_78,lVar44);
    plVar15 = local_70;
    FUN_14009bcf0(local_70,0);
    ppuVar20 = local_60;
    puVar43 = local_90;
    if (local_90[99] != '\0') {
LAB_1400930da:
      puVar43 = local_90;
      ppuVar20 = local_60;
      if (plVar15 == (longlong *)0x0) {
        return (longlong *)0x0;
      }
      goto LAB_14009260c;
    }
    if (plVar15[2] != 0) {
      FUN_14009bcf0(plVar15,(short)plVar15[9] + 1);
      if (puVar43[99] != '\0') goto LAB_14009260c;
      goto LAB_140092ff9;
    }
LAB_140093001:
    if ((puVar43[0x31] & 0x10) != 0) {
      plVar15[0xd] = -1;
    }
  }
  if (*(int *)(ppuVar20 + 6) != 0) goto LAB_14009260c;
  if (puVar43[99] != '\0') goto LAB_14009260c;
  local_78 = (int *)0xffffffffffffffff;
  if (((((local_84 & 0x400) == 0) && (param_5 != (int *)0x0)) && (1 < *(byte *)(plVar15 + 8))) &&
     ((puVar43[0x5d] & 1) == 0)) {
    uVar41 = FUN_14009ca20((undefined4 *)(plVar15 + 0x4b),param_5);
    if (local_178 != (int *)0x0) {
      uVar32 = FUN_14009ca20((undefined4 *)(plVar15 + 0x4b),local_178);
      uVar41 = uVar41 | uVar32;
    }
    ppuVar20 = local_60;
    uVar32 = (ulonglong)*(byte *)(plVar15 + 8);
    if (1 < uVar32) {
      local_78 = (int *)0xffffffffffffffff;
      uVar24 = uVar32;
      do {
        cVar30 = (char)uVar32;
        uVar33 = uVar24 - 1;
        lVar42 = *(longlong *)local_b8[uVar33 * 6 + 5];
        lVar44 = (ulonglong)*(byte *)(lVar42 + 0x10) * 0x70;
        if (((*(byte *)(plVar15[1] + 0x44 + lVar44) & 8) != 0) &&
           (((local_84 & 0x100) != 0 || ((*(byte *)(lVar42 + 0x29) & 0x10) != 0)))) {
          uVar28 = *(ulonglong *)(lVar42 + 8);
          if ((uVar28 & uVar41) == 0) {
            if (0 < (longlong)*(int *)(local_180 + 0x14)) {
              plVar25 = *(longlong **)(local_180 + 0x20);
              plVar39 = plVar25 + (longlong)*(int *)(local_180 + 0x14) * 7;
              plVar17 = plVar25;
              do {
                if (((plVar17[6] & uVar28) != 0) &&
                   (((*(byte *)(*plVar17 + 4) & 1) == 0 ||
                    (*(int *)(*plVar17 + 0x34) != *(int *)(plVar15[1] + lVar44 + 0x4c)))))
                goto LAB_1400930f8;
                plVar17 = plVar17 + 7;
              } while (plVar17 < plVar39);
              do {
                if ((plVar25[6] & uVar28) != 0) {
                  *(byte *)((longlong)plVar25 + 0x12) = *(byte *)((longlong)plVar25 + 0x12) | 4;
                }
                plVar25 = plVar25 + 7;
              } while (plVar25 < plVar39);
            }
            if (uVar24 != uVar32) {
              uVar32 = (ulonglong)(uint)((int)uVar32 - (int)uVar24);
              FUN_1400d2ad0((undefined8 *)(local_b8 + uVar33 * 6),
                            (undefined8 *)(local_b8 + uVar24 * 6),
                            (longlong)((uVar32 << 0x25) + (uVar32 << 0x26)) >> 0x20);
              cVar30 = (char)plVar15[8];
            }
            local_78 = (int *)((ulonglong)local_78 & ~uVar28);
            uVar32 = (ulonglong)(byte)(cVar30 - 1U);
            *(byte *)(plVar15 + 8) = cVar30 - 1U;
            local_b0 = (ulonglong)((int)local_b0 - 1);
          }
LAB_1400930f8:
          puVar43 = local_90;
        }
        bVar9 = 2 < (longlong)uVar24;
        uVar24 = uVar33;
      } while (bVar9);
    }
  }
  *(int *)(*plVar15 + 0xb8) = *(int *)(*plVar15 + 0xb8) + (int)(short)plVar15[9];
  if ((local_84 & 4) == 0) {
    uVar26 = 0;
  }
  else {
    uVar31 = *(uint *)(plVar15[0x76] + 0x28);
    if ((uVar31 & 0x1000) == 0) {
      if ((((local_84 & 8) == 0) ||
          (lVar42 = *(longlong *)(local_a0 + 10), *(char *)(lVar42 + 0x3f) == '\x01')) ||
         ((uVar36 = 2, (local_84 & 0x10) == 0 && ((uVar31 & 0x2000) != 0)))) {
        uVar26 = 0;
        goto LAB_1400932cf;
      }
    }
    else {
      lVar42 = *(longlong *)(local_a0 + 10);
      uVar36 = 1;
    }
    *(undefined1 *)((longlong)plVar15 + 0x42) = uVar36;
    uVar26 = 0;
    if (((uVar31 & 0x40) != 0) && ((*(uint *)(lVar42 + 0x30) & 0x80) == 0)) {
      uVar26 = local_c4 & 8;
      *(uint *)(plVar15[0x76] + 0x28) = uVar31 & 0xffffffbf;
    }
  }
LAB_1400932cf:
  if ((int)local_b0 < 1) {
    uVar14 = *(undefined4 *)(local_80 + 0x13);
    *(undefined4 *)((longlong)plVar15 + 0x4c) = uVar14;
    if (puVar43[99] == '\0') goto LAB_140093837;
  }
  else {
    local_d8 = (int *)CONCAT44(local_d8._4_4_,uVar26);
    puVar35 = local_a0 + 2;
    local_e0 = (int *)CONCAT71(local_e0._1_7_,param_7 == 0 || local_a4 == 0);
    iVar13 = 0;
    pauVar40 = local_b8;
    local_68 = puVar35;
    do {
      plVar15 = local_70;
      uVar41 = (ulonglong)(byte)pauVar40[3][4];
      puVar7 = *(undefined8 **)(puVar35 + uVar41 * 0x1c + 8);
      if (puVar7[0xc] == 0) {
        uVar31 = 0xffff8000;
      }
      else {
        plVar25 = (longlong *)(*(longlong *)(puVar43 + 0x20) + 0x18);
        uVar31 = 0xffffffff;
        do {
          uVar31 = uVar31 + 1;
          lVar42 = *plVar25;
          plVar25 = plVar25 + 4;
        } while (lVar42 != puVar7[0xc]);
      }
      pcVar23 = *(code **)pauVar40[5];
      if ((*(byte *)((longlong)puVar7 + 0x31) & 0x40) == 0) {
        if (*(char *)((longlong)puVar7 + 0x3f) != '\x02') {
          if ((*(uint *)(pcVar23 + 0x28) & 0x400) == 0) {
            if (*(char *)((longlong)puVar7 + 0x3f) != '\x01') {
              if ((*(uint *)(pcVar23 + 0x28) & 0x40) != 0 || local_a4 != 0) {
                local_c0 = pcVar23;
                FUN_140074560((longlong *)local_60,uVar31,*(int *)(puVar7 + 5),'\0',*puVar7);
                goto LAB_14009340b;
              }
              uVar26 = puVar35[uVar41 * 0x1c + 0x11];
              if (*(char *)((longlong)local_70 + 0x42) == '\0') {
                iVar12 = 100;
              }
              else {
                *(uint *)(local_70 + 5) = uVar26;
                iVar12 = 0x65;
              }
              local_c0 = pcVar23;
              FUN_1400741f0((ulonglong *)local_60,uVar26,uVar31,puVar7,iVar12);
              if (((*(char *)((longlong)plVar15 + 0x42) == '\0') &&
                  (*(short *)((longlong)puVar7 + 0x36) < 0x40)) &&
                 ((*(byte *)(puVar7 + 6) & 0xe0) == 0)) {
                uVar32 = *(ulonglong *)(puVar35 + uVar41 * 0x1c + 0x16);
                lVar42 = 0x3f;
                if (uVar32 != 0) {
                  for (; uVar32 >> lVar42 == 0; lVar42 = lVar42 + -1) {
                  }
                }
                plVar15 = (longlong *)(lVar42 + 1);
                if (uVar32 == 0) {
                  plVar15 = (longlong *)0x0;
                }
                FUN_140011cb0((longlong *)local_80,-1,plVar15,0xfffffffd);
              }
              pcVar23 = local_c0;
              puVar43 = local_90;
              if (0 < (longlong)*(int *)(local_80 + 0x13)) {
                *(short *)(local_80[0x12] + (longlong)*(int *)(local_80 + 0x13) * 0x18 + -0x16) =
                     (short)local_d8;
              }
            }
          }
          else {
            for (plVar15 = (longlong *)puVar7[10]; plVar15 != (longlong *)0x0;
                plVar15 = (longlong *)plVar15[5]) {
              if ((undefined *)*plVar15 == puVar43) goto LAB_1400933de;
            }
            plVar15 = (longlong *)0x0;
LAB_1400933de:
            local_c0 = pcVar23;
            FUN_140073cc0((longlong *)local_80,0xab,puVar35[uVar41 * 0x1c + 0x11],0,0,plVar15,
                          0xfffffff4);
LAB_14009340b:
            pcVar23 = local_c0;
          }
        }
      }
      if (((byte)pcVar23[0x29] & 2) != 0) {
        lVar42 = *(longlong *)(pcVar23 + 0x20);
        if ((((*(byte *)(puVar7 + 6) & 0x80) == 0) || (local_a4 == 0)) ||
           ((*(uint *)(lVar42 + 100) & 3) != 2)) {
          iVar12 = param_7;
          if (*(char *)((longlong)local_70 + 0x42) == '\0') {
            uVar36 = 99;
            if ((char)local_e0 != '\0') {
              iVar12 = *(int *)((longlong)local_60 + 0x34);
              *(int *)((longlong)local_60 + 0x34) = iVar12 + 1;
              uVar36 = 100;
            }
          }
          else {
            lVar44 = *(longlong *)(*(longlong *)(puVar35 + uVar41 * 0x1c + 8) + 0x10);
            if ((lVar44 != 0) && (lVar44 != lVar42)) {
              do {
                iVar12 = iVar12 + 1;
                lVar44 = *(longlong *)(lVar44 + 0x28);
                if (lVar44 == 0) break;
              } while (lVar44 != lVar42);
            }
            *(int *)((longlong)local_70 + 0x2c) = iVar12;
            uVar36 = 0x65;
          }
          *(int *)(*pauVar40 + 8) = iVar12;
          uVar14 = *(undefined4 *)(lVar42 + 0x58);
          iVar6 = *(int *)(local_80 + 0x13);
          lVar44 = (longlong)iVar6;
          if (iVar6 < *(int *)((longlong)local_80 + 0x9c)) {
            *(int *)(local_80 + 0x13) = iVar6 + 1;
            puVar8 = local_80[0x12];
            puVar8[lVar44 * 0x18] = uVar36;
            *(undefined2 *)(puVar8 + lVar44 * 0x18 + 2) = 0;
            *(int *)(puVar8 + lVar44 * 0x18 + 4) = iVar12;
            *(undefined4 *)(puVar8 + lVar44 * 0x18 + 8) = uVar14;
            *(uint *)(puVar8 + lVar44 * 0x18 + 0xc) = uVar31;
            *(undefined8 *)(puVar8 + lVar44 * 0x18 + 0x10) = 0;
            puVar8[lVar44 * 0x18 + 1] = 0;
          }
          else {
            FUN_1400535b0((longlong)local_80,uVar36,iVar12,uVar14,uVar31);
          }
          plVar15 = (longlong *)local_60[2];
          piVar19 = FUN_140074710((ulonglong *)local_60,lVar42);
          puVar35 = local_68;
          if (piVar19 != (int *)0x0) {
            if (*(char *)(*plVar15 + 99) == '\0') {
              lVar42 = plVar15[0x12];
              lVar44 = plVar15[0x13];
              *(undefined1 *)(lVar42 + -0x17 + (longlong)(int)lVar44 * 0x18) = 0xf7;
              *(int **)(lVar42 + -8 + (longlong)(int)lVar44 * 0x18) = piVar19;
            }
            else if (*(longlong *)(*plVar15 + 0x300) == 0) {
              FUN_14002fee0(piVar19);
            }
          }
          if ((((*(uint *)(pcVar23 + 0x28) & 0x188002) == 0 &&
                (*(uint *)(pcVar23 + 0x28) & 0xf) != 0) &&
              ((*(byte *)((longlong)local_70 + 0x3c) & 1) == 0)) &&
             (*(char *)((longlong)local_70 + 0x43) != '\x02')) {
            if (0 < (longlong)*(int *)(local_80 + 0x13)) {
              *(undefined2 *)(local_80[0x12] + (longlong)*(int *)(local_80 + 0x13) * 0x18 + -0x16) =
                   2;
            }
          }
        }
        else {
          *(undefined4 *)(*pauVar40 + 8) = *(undefined4 *)(*pauVar40 + 4);
          puVar35 = local_68;
        }
      }
      if (-1 < (int)uVar31) {
        ppuVar20 = (undefined **)local_60[0x14];
        if ((undefined **)local_60[0x14] == (undefined **)0x0) {
          ppuVar20 = local_60;
        }
        if (((*(uint *)((longlong)ppuVar20 + 0x74) >> (uVar31 & 0x1f) & 1) == 0) &&
           (*(uint *)((longlong)ppuVar20 + 0x74) =
                 *(uint *)((longlong)ppuVar20 + 0x74) | 1 << ((byte)uVar31 & 0x1f), uVar31 == 1)) {
          FUN_140020ab0((longlong *)ppuVar20);
        }
      }
      ppuVar20 = local_60;
      plVar15 = local_70;
      iVar13 = iVar13 + 1;
      pauVar40 = pauVar40 + 6;
    } while (iVar13 != (int)local_b0);
    *(undefined4 *)((longlong)local_70 + 0x4c) = *(undefined4 *)(local_80 + 0x13);
    if (puVar43[99] == '\0') {
      uVar41 = local_b0 & 0xffffffff;
      uVar32 = 0;
      do {
        if ((*(int *)(ppuVar20 + 6) != 0) ||
           (((*(byte *)(*(longlong *)local_b8[5] + 0x29) & 0x40) != 0 &&
            (FUN_14009ca90((ulonglong *)ppuVar20,(longlong *)local_98,
                           (char *)(puVar35 + (ulonglong)(byte)local_b8[3][4] * 0x1c),
                           (ulonglong)local_78,(longlong)local_b8), puVar43[99] != '\0'))))
        goto LAB_14009260c;
        pauVar40 = local_b8;
        FUN_14009d990((longlong *)ppuVar20,(longlong)local_a0,(longlong)local_b8,(ushort)local_c4);
        *(undefined4 *)pauVar40[2] = *(undefined4 *)(local_80 + 0x13);
        local_78 = (int *)FUN_14009de40(ppuVar20,local_80,(undefined *)plVar15,(uint)uVar32,
                                        (int *)pauVar40,(ulonglong)local_78);
        *(undefined4 *)(plVar15 + 6) = *(undefined4 *)(pauVar40[1] + 8);
        uVar32 = uVar32 + 1;
        local_b8 = pauVar40 + 6;
      } while (uVar41 != uVar32);
      uVar14 = *(undefined4 *)(local_80 + 0x13);
LAB_140093837:
      *(undefined4 *)(plVar15 + 10) = uVar14;
      return plVar15;
    }
  }
LAB_14009260c:
  FUN_1400a1240(plVar15);
  *(int *)(ppuVar20 + 0x17) = (int)plVar15[7];
  FUN_1400a1350((longlong)puVar43,plVar15);
  return (longlong *)0x0;
LAB_140092a92:
  bVar4 = *(byte *)(*plVar15 + lVar18);
  bVar3 = *(byte *)(lVar44 + lVar18);
  pcVar37 = (char *)(ulonglong)bVar3;
  if (bVar4 == bVar3) {
    if ((ulonglong)bVar4 == 0) {
      sVar5 = *(short *)(*(longlong *)(lVar42 + 8) + uVar41 * 2);
      pcVar27 = (char *)0x0;
      pcVar23 = local_98;
      if (-1 < (longlong)sVar5) {
        if ((*(byte *)(*(longlong *)(*(longlong *)(lVar42 + 0x18) + 8) + 8 + (longlong)sVar5 * 0x18)
            & 0xf) == 0) goto LAB_140092855;
        goto LAB_140092899;
      }
      if (sVar5 != -1) goto LAB_140092855;
      goto LAB_140092899;
    }
  }
  else {
    pcVar27 = (char *)(ulonglong)(byte)(&DAT_1400fd2b0)[bVar4];
    if ((&DAT_1400fd2b0)[bVar4] != (byte)*(uint *)((longlong)pcVar37 + 0x1400fd2b0))
    goto LAB_1400929ad;
  }
  lVar18 = lVar18 + 1;
  goto LAB_140092a92;
LAB_1400929ad:
  iVar13 = *param_5;
LAB_1400929c0:
  lVar29 = lVar29 + 1;
  if (iVar13 <= lVar29) {
    pcVar23 = local_98;
    goto LAB_140092855;
  }
  goto LAB_1400929d0;
LAB_1400927f8:
  *(undefined1 *)((longlong)local_70 + 0x43) = 1;
  goto LAB_140092b13;
LAB_140092c08:
  lVar29 = *(longlong *)(lVar29 + 0x28);
  if (lVar29 == 0) goto LAB_140092d58;
  goto LAB_140092c15;
}

