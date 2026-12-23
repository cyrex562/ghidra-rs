
ulonglong FUN_14008e2c0(ulonglong *param_1,byte *param_2,undefined8 *param_3,ulonglong param_4)

{
  byte *pbVar1;
  longlong lVar2;
  uint *puVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  byte bVar9;
  char cVar10;
  byte bVar11;
  short sVar12;
  short sVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  undefined4 uVar17;
  longlong *plVar18;
  longlong lVar19;
  longlong *plVar20;
  uint *puVar21;
  undefined8 *puVar22;
  uint *puVar23;
  undefined1 *puVar24;
  undefined4 extraout_var;
  longlong *plVar25;
  undefined8 uVar26;
  ulonglong *puVar27;
  int iVar28;
  ulonglong uVar29;
  longlong lVar30;
  byte *pbVar31;
  ulonglong uVar32;
  uint uVar33;
  uint uVar34;
  uint uVar35;
  int iVar36;
  ulonglong uVar37;
  char *pcVar38;
  ulonglong uVar39;
  undefined4 uVar40;
  byte *pbVar41;
  int *piVar42;
  ulonglong uVar43;
  undefined **ppuVar44;
  byte local_168 [4];
  int local_164;
  undefined4 local_160;
  undefined8 local_15c;
  undefined8 local_150;
  ulonglong local_140;
  longlong *local_138;
  ulonglong local_130;
  longlong *local_128;
  ulonglong local_120;
  undefined8 local_118;
  undefined4 uStack_110;
  undefined4 uStack_10c;
  undefined4 uStack_108;
  undefined4 uStack_104;
  undefined8 uStack_100;
  undefined8 local_f8;
  int local_e4;
  uint local_e0;
  uint local_dc;
  undefined4 local_d8;
  undefined8 local_d4;
  undefined8 local_c8;
  int *local_c0;
  ulonglong local_b8;
  ulonglong local_b0;
  ulonglong local_a8;
  undefined8 local_a0;
  int local_94;
  int local_90;
  uint local_8c;
  ulonglong local_88;
  ulonglong local_80;
  byte *local_78;
  undefined8 *local_70;
  int *local_68;
  undefined **local_60;
  
  uVar43 = *param_1;
  pbVar1 = *(byte **)(param_2 + 0x50);
  local_f8 = param_3[4];
  local_118 = *param_3;
  uStack_100 = param_3[3];
  uStack_108 = (undefined4)param_3[2];
  uStack_104 = (undefined4)((ulonglong)param_3[2] >> 0x20);
  uStack_110 = (undefined4)param_3[1];
  uStack_10c = (undefined4)((ulonglong)param_3[1] >> 0x20);
  plVar18 = (longlong *)param_1[2];
  local_70 = param_3;
  if (plVar18 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(uVar43 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar18 = FUN_1400119b0((longlong *)param_1);
  }
  bVar11 = (byte)local_118;
  if ((byte)local_118 == 0xc) {
    uVar34 = **(uint **)(param_2 + 0x20);
    param_4 = (ulonglong)uVar34;
    iVar36 = (int)plVar18[0x13];
    lVar19 = (longlong)iVar36;
    if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar36 + 1;
      lVar30 = plVar18[0x12];
      *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0x73;
      *(uint *)(lVar30 + 4 + lVar19 * 0x18) = local_118._4_4_;
      *(uint *)(lVar30 + 8 + lVar19 * 0x18) = uVar34;
      *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x73,local_118._4_4_,uVar34,0);
    }
    local_118 = CONCAT71(local_118._1_7_,0xe);
    bVar11 = 0xe;
  }
  local_88 = uVar43;
  local_60 = (undefined **)param_1;
  if ((*(uint *)(param_2 + 4) & 0x400) != 0) {
    lVar19 = *(longlong *)(param_2 + 0x60);
    if (*(longlong *)(param_2 + 0x70) == 0) {
      uVar34 = 1;
      pbVar41 = param_2;
      do {
        pbVar31 = *(byte **)(pbVar41 + 0x50);
        if (pbVar31 == (byte *)0x0) {
          FUN_14007d180(param_1,'\0',"SCAN %d CONSTANT ROW%s",(ulonglong)uVar34);
          goto LAB_14008e8b0;
        }
        uVar34 = uVar34 + (lVar19 == 0);
        pbVar41 = pbVar31;
      } while (*(longlong *)(pbVar31 + 0x70) == 0);
    }
  }
  if ((*(uint *)(param_2 + 4) & 0x2000) != 0) {
    pbVar41 = param_2;
    do {
      if ((pbVar41[5] & 0x20) == 0) {
        if (*(longlong *)(param_2 + 0x70) != 0) {
          FUN_1400117e0((longlong *)param_1);
          goto LAB_1400904c5;
        }
        piVar42 = *(int **)(param_2 + 0x28);
        local_78 = (byte *)CONCAT44(local_78._4_4_,**(undefined4 **)(param_2 + 0x20));
        plVar20 = (longlong *)param_1[2];
        uVar43 = *param_1;
        if (((*(code **)(uVar43 + 0x1f8) != (code *)0x0) && (*(char *)(uVar43 + 0xc5) == '\0')) &&
           (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
          uVar34 = (**(code **)(uVar43 + 0x1f8))
                             (*(undefined8 *)(uVar43 + 0x200),0x21,0,0,0,param_1[0x2a]);
          if (uVar34 == 1) {
            uVar17 = 0x17;
          }
          else {
            if ((uVar34 & 0xfffffffd) == 0) {
              if (uVar34 == 0) goto LAB_14008e942;
              goto LAB_1400904c5;
            }
            uVar17 = 1;
          }
          FUN_1400117e0((longlong *)param_1);
          *(undefined4 *)(param_1 + 3) = uVar17;
          goto LAB_1400904c5;
        }
LAB_14008e942:
        iVar36 = *(int *)((longlong)param_1 + 0x44) + -1;
        *(int *)((longlong)param_1 + 0x44) = iVar36;
        param_2[2] = 0x40;
        param_2[3] = 1;
        FUN_1400913d0(param_1,(longlong)param_2,iVar36);
        uVar26 = *(undefined8 *)(param_2 + 0x60);
        local_8c = *(uint *)(param_2 + 8);
        uVar43 = (ulonglong)local_8c;
        local_90 = *(int *)(param_2 + 0xc);
        param_2[0x60] = 0;
        param_2[0x61] = 0;
        param_2[0x62] = 0;
        param_2[99] = 0;
        param_2[100] = 0;
        param_2[0x65] = 0;
        param_2[0x66] = 0;
        param_2[0x67] = 0;
        param_2[8] = 0;
        param_2[9] = 0;
        param_2[10] = 0;
        param_2[0xb] = 0;
        param_2[0xc] = 0;
        param_2[0xd] = 0;
        param_2[0xe] = 0;
        param_2[0xf] = 0;
        if ((longlong)*piVar42 < 1) goto LAB_14008e9b4;
        lVar19 = 0;
        goto LAB_14008e9a0;
      }
      pbVar41 = *(byte **)(pbVar41 + 0x50);
    } while (pbVar41 != (byte *)0x0);
  }
  puVar23 = *(uint **)(param_2 + 0x48);
  if (puVar23 != (uint *)0x0) {
    uVar43 = *param_1;
    plVar18 = (longlong *)param_1[2];
    uVar34 = *(uint *)((longlong)param_1 + 0x44);
    local_8c = uVar34 - 2;
    *(uint *)((longlong)param_1 + 0x44) = local_8c;
    local_80 = (ulonglong)*param_2;
    local_78 = *(byte **)(param_2 + 0x50);
    uVar32 = (ulonglong)*puVar23;
    if ((*param_2 != 0x86) && (*(char *)(uVar43 + 99) == '\0')) {
      uVar35 = 1;
      do {
        if (**(int **)(param_2 + 0x20) < (int)uVar35) break;
        iVar36 = (int)uVar32;
        if (iVar36 < 1) {
          iVar14 = 0;
LAB_14008ea42:
          if (iVar14 == iVar36) goto LAB_14008ea47;
        }
        else {
          iVar14 = 0;
          puVar21 = puVar23;
          do {
            puVar21 = puVar21 + 8;
            if (uVar35 == (ushort)*puVar21) goto LAB_14008ea42;
            iVar14 = iVar14 + 1;
          } while (iVar36 != iVar14);
LAB_14008ea47:
          pcVar38 = (char *)FUN_14001cfd0(uVar43,0x49);
          if (pcVar38 == (char *)0x0) {
            pbVar41 = (byte *)0x7;
            goto LAB_140090d4d;
          }
          pcVar38[0] = '\0';
          pcVar38[1] = '\0';
          pcVar38[2] = '\0';
          pcVar38[3] = '\0';
          pcVar38[4] = '\0';
          pcVar38[5] = '\0';
          pcVar38[6] = '\0';
          pcVar38[7] = '\0';
          pcVar38[8] = '\0';
          pcVar38[9] = '\0';
          pcVar38[10] = '\0';
          pcVar38[0xb] = '\0';
          pcVar38[0xc] = '\0';
          pcVar38[0xd] = '\0';
          pcVar38[0xe] = '\0';
          pcVar38[0xf] = '\0';
          pcVar38[0x30] = '\0';
          pcVar38[0x31] = '\0';
          pcVar38[0x32] = '\0';
          pcVar38[0x33] = '\0';
          pcVar38[0x34] = '\0';
          pcVar38[0x35] = '\0';
          pcVar38[0x36] = '\0';
          pcVar38[0x37] = '\0';
          pcVar38[0x38] = '\0';
          pcVar38[0x39] = '\0';
          pcVar38[0x3a] = '\0';
          pcVar38[0x3b] = '\0';
          pcVar38[0x3c] = '\0';
          pcVar38[0x3d] = '\0';
          pcVar38[0x3e] = '\0';
          pcVar38[0x3f] = '\0';
          pcVar38[0x20] = '\0';
          pcVar38[0x21] = '\0';
          pcVar38[0x22] = '\0';
          pcVar38[0x23] = '\0';
          pcVar38[0x24] = '\0';
          pcVar38[0x25] = '\0';
          pcVar38[0x26] = '\0';
          pcVar38[0x27] = '\0';
          pcVar38[0x28] = '\0';
          pcVar38[0x29] = '\0';
          pcVar38[0x2a] = '\0';
          pcVar38[0x2b] = '\0';
          pcVar38[0x2c] = '\0';
          pcVar38[0x2d] = '\0';
          pcVar38[0x2e] = '\0';
          pcVar38[0x2f] = '\0';
          pcVar38[0x10] = '\0';
          pcVar38[0x11] = '\0';
          pcVar38[0x12] = '\0';
          pcVar38[0x13] = '\0';
          pcVar38[0x14] = '\0';
          pcVar38[0x15] = '\0';
          pcVar38[0x16] = '\0';
          pcVar38[0x17] = '\0';
          pcVar38[0x18] = '\0';
          pcVar38[0x19] = '\0';
          pcVar38[0x1a] = '\0';
          pcVar38[0x1b] = '\0';
          pcVar38[0x1c] = '\0';
          pcVar38[0x1d] = '\0';
          pcVar38[0x1e] = '\0';
          pcVar38[0x1f] = '\0';
          pcVar38[0x40] = '\0';
          pcVar38[0x41] = '\0';
          pcVar38[0x42] = '\0';
          pcVar38[0x43] = '\0';
          pcVar38[0x44] = '\0';
          pcVar38[0x45] = '\0';
          pcVar38[0x46] = '\0';
          pcVar38[0x47] = '\0';
          *pcVar38 = -0x66;
          pcVar38[0x32] = -1;
          pcVar38[0x33] = -1;
          *(char **)(pcVar38 + 8) = pcVar38 + 0x48;
          pcVar38[0x48] = '\0';
          pcVar38[0x28] = '\x01';
          pcVar38[0x29] = '\0';
          pcVar38[0x2a] = '\0';
          pcVar38[0x2b] = '\0';
          pcVar38[4] = '\0';
          pcVar38[5] = '\x04';
          pcVar38[6] = '\0';
          pcVar38[7] = '\0';
          *(uint *)(pcVar38 + 8) = uVar35;
          if (puVar23 == (uint *)0x0) {
            puVar23 = (uint *)FUN_1400b0080((longlong)*local_60,pcVar38);
LAB_14008eae2:
            *(uint **)(param_2 + 0x48) = puVar23;
            if (puVar23 == (uint *)0x0) {
              puVar23 = (uint *)0x0;
              goto LAB_14008e9fc;
            }
          }
          else {
            uVar33 = *puVar23;
            lVar19 = (longlong)(int)uVar33;
            if ((int)puVar23[1] <= (int)uVar33) {
              puVar23 = (uint *)FUN_1400b0150((longlong)*local_60,(int *)puVar23,pcVar38);
              goto LAB_14008eae2;
            }
            *puVar23 = uVar33 + 1;
            puVar21 = puVar23 + lVar19 * 8 + 4;
            puVar21[0] = 0;
            puVar21[1] = 0;
            puVar21[2] = 0;
            puVar21[3] = 0;
            (puVar23 + lVar19 * 8 + 8)[0] = 0;
            (puVar23 + lVar19 * 8 + 8)[1] = 0;
            *(char **)(puVar23 + lVar19 * 8 + 2) = pcVar38;
            *(uint **)(param_2 + 0x48) = puVar23;
          }
          uVar32 = (ulonglong)(iVar36 + 1);
          *(ushort *)(puVar23 + (longlong)iVar36 * 8 + 8) = (ushort)uVar35;
        }
LAB_14008e9fc:
        uVar35 = uVar35 + 1;
      } while (*(char *)(uVar43 + 99) == '\0');
    }
    iVar36 = (int)uVar32;
    uVar35 = iVar36 + 1;
    local_b8 = (ulonglong)uVar34;
    plVar20 = FUN_14001cfd0(uVar43,(longlong)(int)uVar35 << 2);
    ppuVar44 = local_60;
    local_a8 = 0;
    local_140 = uVar32;
    if (plVar20 == (longlong *)0x0) {
      local_128 = (longlong *)0x0;
    }
    else {
      *(int *)plVar20 = iVar36;
      if (0 < iVar36) {
        puVar21 = puVar23 + 2;
        uVar29 = (ulonglong)uVar35;
        uVar32 = 1;
        if ((0xc < uVar35) &&
           (((int *)((longlong)puVar23 + uVar29 * 0x20 + -0x1e) <= (int *)((longlong)plVar20 + 4U)
            || ((uint *)((longlong)plVar20 + uVar29 * 4) <= puVar23 + 8)))) {
          uVar37 = uVar29 - 1 & 0xfffffffffffffff8;
          uVar32 = uVar37 + 1;
          puVar21 = puVar21 + uVar37 * 8;
          uVar39 = 0;
          puVar3 = puVar23;
          do {
            uVar34 = puVar3[0x10];
            uVar33 = puVar3[0x18];
            uVar4 = puVar3[0x20];
            uVar5 = puVar3[0x28];
            uVar6 = puVar3[0x30];
            uVar7 = puVar3[0x38];
            uVar8 = puVar3[0x40];
            piVar42 = (int *)((longlong)plVar20 + uVar39 * 4 + 4);
            *piVar42 = (ushort)puVar3[8] - 1;
            piVar42[1] = (ushort)uVar34 - 1;
            piVar42[2] = (ushort)uVar33 - 1;
            piVar42[3] = (ushort)uVar4 - 1;
            piVar42 = (int *)((longlong)plVar20 + uVar39 * 4 + 0x14);
            *piVar42 = (ushort)uVar5 - 1;
            piVar42[1] = (ushort)uVar6 - 1;
            piVar42[2] = (ushort)uVar7 - 1;
            piVar42[3] = (ushort)uVar8 - 1;
            uVar39 = uVar39 + 8;
            puVar3 = puVar3 + 0x40;
          } while (uVar37 != uVar39);
          if (uVar29 - 1 == uVar37) goto LAB_14008e61b;
        }
        uVar34 = uVar35 - (int)uVar32 & 3;
        uVar39 = (ulonglong)uVar34;
        uVar37 = uVar32;
        if (uVar34 != 0) {
          do {
            *(uint *)((longlong)plVar20 + uVar37 * 4) = (ushort)puVar21[6] - 1;
            uVar37 = uVar37 + 1;
            puVar21 = puVar21 + 8;
            uVar39 = uVar39 - 1;
          } while (uVar39 != 0);
        }
        if (uVar32 - uVar29 < 0xfffffffffffffffd) {
          puVar21 = puVar21 + 0x1e;
          do {
            *(uint *)((longlong)plVar20 + uVar37 * 4) = (ushort)puVar21[-0x18] - 1;
            *(uint *)((longlong)plVar20 + uVar37 * 4 + 4) = (ushort)puVar21[-0x10] - 1;
            *(uint *)((longlong)plVar20 + uVar37 * 4 + 8) = (ushort)puVar21[-8] - 1;
            *(uint *)((longlong)plVar20 + uVar37 * 4 + 0xc) = (ushort)*puVar21 - 1;
            uVar37 = uVar37 + 4;
            puVar21 = puVar21 + 0x20;
          } while (uVar29 != uVar37);
        }
      }
LAB_14008e61b:
      local_128 = FUN_14009a990((ulonglong *)local_60,(longlong)param_2);
    }
    *(uint **)(param_2 + 0x48) = puVar23;
    puVar22 = FUN_14007f0d0((longlong)*ppuVar44,(int *)puVar23,0);
    *(undefined8 **)(local_78 + 0x48) = puVar22;
    local_138 = plVar20;
    local_130 = uVar43;
    if ((char)local_80 == -0x7a) {
      plVar20 = (longlong *)0x0;
LAB_14008ebc3:
      cVar10 = (char)local_80;
    }
    else {
      iVar36 = **(int **)(param_2 + 0x20);
      lVar30 = (longlong)iVar36;
      uVar34 = *(int *)(ppuVar44 + 7) + 1;
      local_a8 = (ulonglong)uVar34;
      iVar15 = (int)(lVar30 + 1);
      *(int *)(ppuVar44 + 7) = *(int *)(ppuVar44 + 7) + iVar15;
      iVar14 = (int)plVar18[0x13];
      lVar19 = (longlong)iVar14;
      if (iVar14 < *(int *)((longlong)plVar18 + 0x9c)) {
        *(int *)(plVar18 + 0x13) = iVar14 + 1;
        lVar2 = plVar18[0x12];
        *(undefined8 *)(lVar2 + lVar19 * 0x18) = 0x46;
        *(uint *)(lVar2 + 8 + lVar19 * 0x18) = uVar34;
        *(undefined4 *)(lVar2 + 0xc + lVar19 * 0x18) = 0;
        *(undefined8 *)(lVar2 + 0x10 + lVar19 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar18,0x46,0,uVar34,0);
      }
      uVar32 = (ulonglong)(iVar15 * 9 + -8);
      plVar20 = FUN_14001cfd0(uVar43,uVar32 + 0x28);
      if (plVar20 != (longlong *)0x0) {
        plVar20[3] = (longlong)(plVar20 + lVar30 + 5);
        *(short *)((longlong)plVar20 + 6) = (short)iVar36;
        *(short *)(plVar20 + 1) = (short)(lVar30 + 1);
        *(undefined1 *)((longlong)plVar20 + 4) = *(undefined1 *)(uVar43 + 0x60);
        plVar20[2] = uVar43;
        *(undefined4 *)plVar20 = 1;
        FUN_1400d1de0((undefined1 (*) [16])(plVar20 + 5),0,uVar32);
        ppuVar44 = local_60;
        if (iVar36 < 1) goto LAB_14008ebb5;
        lVar19 = 0;
        do {
          puVar22 = FUN_14009a930((ulonglong *)ppuVar44,(longlong)param_2,(int)lVar19);
          plVar20[lVar19 + 4] = (longlong)puVar22;
          *(undefined1 *)(plVar20[3] + lVar19) = 0;
          lVar19 = lVar19 + 1;
        } while (lVar30 != lVar19);
        goto LAB_14008ebc3;
      }
      if (*(char *)(uVar43 + 99) != '\0') {
        plVar20 = (longlong *)0x0;
LAB_14008ebb5:
        ppuVar44 = local_60;
        goto LAB_14008ebc3;
      }
      cVar10 = (char)local_80;
      ppuVar44 = local_60;
      if (*(char *)(uVar43 + 100) == '\0') {
        *(undefined1 *)(uVar43 + 99) = 1;
        if (0 < *(int *)(uVar43 + 0xe4)) {
          *(undefined4 *)(uVar43 + 0x198) = 1;
        }
        *(int *)(uVar43 + 0x1a0) = *(int *)(uVar43 + 0x1a0) + 1;
        *(undefined2 *)(uVar43 + 0x1a4) = 0;
        if (*(longlong *)(uVar43 + 0x160) == 0) goto LAB_14008f489;
        *(undefined4 *)(*(longlong *)(uVar43 + 0x160) + 0x18) = 7;
        plVar20 = (longlong *)0x0;
      }
      else {
LAB_14008f489:
        plVar20 = (longlong *)0x0;
      }
    }
    pbVar1 = local_78;
    iVar36 = (int)local_b8 + -1;
    param_2[0x50] = 0;
    param_2[0x51] = 0;
    param_2[0x52] = 0;
    param_2[0x53] = 0;
    param_2[0x54] = 0;
    param_2[0x55] = 0;
    param_2[0x56] = 0;
    param_2[0x57] = 0;
    local_78[0x58] = 0;
    local_78[0x59] = 0;
    local_78[0x5a] = 0;
    local_78[0x5b] = 0;
    local_78[0x5c] = 0;
    local_78[0x5d] = 0;
    local_78[0x5e] = 0;
    local_78[0x5f] = 0;
    FUN_140089f60((longlong *)ppuVar44,(longlong)param_2,*(int **)(param_2 + 0x48));
    if (*(longlong *)(pbVar1 + 0x50) == 0) {
      FUN_140089f60((longlong *)ppuVar44,(longlong)pbVar1,*(int **)(pbVar1 + 0x48));
    }
    local_94 = iVar36;
    FUN_1400913d0((ulonglong *)ppuVar44,(longlong)param_2,iVar36);
    plVar25 = local_138;
    iVar14 = *(int *)(param_2 + 8);
    iVar36 = 0;
    uVar43 = 0;
    if (iVar14 != 0 && cVar10 == -0x7a) {
      iVar36 = *(int *)(local_60 + 7) + 1;
      uVar34 = *(int *)(local_60 + 7) + 2;
      uVar43 = (ulonglong)uVar34;
      *(uint *)(local_60 + 7) = uVar34;
      iVar15 = *(int *)(param_2 + 0xc) + 1;
      if (*(int *)(param_2 + 0xc) == 0) {
        iVar15 = iVar14;
      }
      iVar14 = (int)plVar18[0x13];
      lVar19 = (longlong)iVar14;
      if (iVar14 < *(int *)((longlong)plVar18 + 0x9c)) {
        *(int *)(plVar18 + 0x13) = iVar14 + 1;
        lVar30 = plVar18[0x12];
        *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0x4e;
        *(int *)(lVar30 + 4 + lVar19 * 0x18) = iVar15;
        *(int *)(lVar30 + 8 + lVar19 * 0x18) = iVar36;
        *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
        *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar18,0x4e,iVar15,iVar36,0);
      }
      iVar14 = (int)plVar18[0x13];
      lVar19 = (longlong)iVar14;
      if (iVar14 < *(int *)((longlong)plVar18 + 0x9c)) {
        *(int *)(plVar18 + 0x13) = iVar14 + 1;
        lVar30 = plVar18[0x12];
        *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0x4e;
        *(int *)(lVar30 + 4 + lVar19 * 0x18) = iVar36;
        *(uint *)(lVar30 + 8 + lVar19 * 0x18) = uVar34;
        *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
        *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar18,0x4e,iVar36,uVar34,0);
      }
    }
    if (*(char **)(param_2 + 0x60) != (char *)0x0) {
      FUN_14004fd70(local_130,*(char **)(param_2 + 0x60));
    }
    param_2[0x60] = 0;
    param_2[0x61] = 0;
    param_2[0x62] = 0;
    param_2[99] = 0;
    param_2[100] = 0;
    param_2[0x65] = 0;
    param_2[0x66] = 0;
    param_2[0x67] = 0;
    uVar34 = *(uint *)(local_60 + 7);
    local_68 = (int *)(ulonglong)uVar34;
    local_dc = uVar34 + 1;
    local_164 = uVar34 + 2;
    local_90 = uVar34 + 4;
    *(int *)(local_60 + 7) = local_90;
    local_e0 = CONCAT31(local_e0._1_3_,0xd);
    local_88 = CONCAT44(local_88._4_4_,local_dc);
    local_d8 = 0;
    local_c8 = 0;
    local_d4 = 0;
    local_168[0] = 0xd;
    local_a0 = CONCAT44(local_a0._4_4_,local_164);
    local_160 = 0;
    local_150 = 0;
    local_15c = 0;
    if ((byte)(*param_2 + 0x7a) < 3) {
      pcVar38 = (&PTR_s_UNION_ALL_140108da0)[(byte)(*param_2 + 0x7a)];
    }
    else {
      pcVar38 = "UNION";
    }
    local_b0 = uVar43;
    FUN_14007d180(local_60,'\x01',"MERGE (%s)",pcVar38);
    iVar15 = (int)plVar18[0x13];
    iVar14 = iVar15 + 1;
    if (iVar15 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar30 = (longlong)iVar15;
      *(int *)(plVar18 + 0x13) = iVar14;
      lVar19 = plVar18[0x12];
      *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0xd;
      *(undefined4 *)(lVar19 + 4 + lVar30 * 0x18) = (undefined4)local_88;
      *(undefined4 *)(lVar19 + 8 + lVar30 * 0x18) = 0;
      *(int *)(lVar19 + 0xc + lVar30 * 0x18) = iVar14;
      *(undefined8 *)(lVar19 + 0x10 + lVar30 * 0x18) = 0;
    }
    else {
      pcVar38 = (char *)0x0;
      iVar15 = FUN_1400535b0((longlong)plVar18,0xd,(undefined4)local_88,0,iVar14);
    }
    ppuVar44 = local_60;
    pbVar1 = local_78;
    *(int *)(local_78 + 8) = iVar36;
    FUN_14007d180(local_60,'\x01',&DAT_140105aa2,pcVar38);
    FUN_14005fa20(ppuVar44,pbVar1,(byte *)&local_e0,(ulonglong)pcVar38);
    iVar36 = (int)plVar18[0x13];
    lVar19 = (longlong)iVar36;
    if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar36 + 1;
      lVar30 = plVar18[0x12];
      *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0x43;
      *(undefined4 *)(lVar30 + 4 + lVar19 * 0x18) = (undefined4)local_88;
      *(undefined1 (*) [16])(lVar30 + 8 + lVar19 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      pcVar38 = (char *)0x0;
      FUN_1400535b0((longlong)plVar18,0x43,(undefined4)local_88,0,0);
    }
    uVar32 = local_a8;
    uVar43 = local_b0;
    lVar19 = plVar18[3];
    *(undefined1 *)(lVar19 + 0x1f) = 0;
    *(undefined4 *)(lVar19 + 0x28) = 0;
    uVar34 = *(uint *)(plVar18 + 0x13);
    local_120 = (ulonglong)uVar34;
    if (*(char *)(*plVar18 + 99) == '\0') {
      iVar36 = uVar34 - 1;
      if (-1 < iVar15) {
        iVar36 = iVar15;
      }
      puVar24 = (undefined1 *)((longlong)iVar36 * 0x18 + plVar18[0x12]);
    }
    else {
      puVar24 = &DAT_14011eb68;
    }
    *(uint *)(puVar24 + 8) = uVar34;
    iVar36 = uVar34 + 1;
    if ((int)uVar34 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar30 = (longlong)(int)uVar34;
      *(int *)(plVar18 + 0x13) = iVar36;
      lVar19 = plVar18[0x12];
      *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0xd;
      *(undefined4 *)(lVar19 + 4 + lVar30 * 0x18) = (undefined4)local_a0;
      *(undefined4 *)(lVar19 + 8 + lVar30 * 0x18) = 0;
      *(int *)(lVar19 + 0xc + lVar30 * 0x18) = iVar36;
      *(undefined8 *)(lVar19 + 0x10 + lVar30 * 0x18) = 0;
    }
    else {
      pcVar38 = (char *)0x0;
      iVar36 = FUN_1400535b0((longlong)plVar18,0xd,(undefined4)local_a0,0,iVar36);
      local_120 = CONCAT44(extraout_var,iVar36);
    }
    ppuVar44 = local_60;
    local_68 = (int *)(ulonglong)((int)local_68 + 3);
    uVar26 = *(undefined8 *)(param_2 + 8);
    *(int *)(param_2 + 8) = (int)uVar43;
    param_2[0xc] = 0;
    param_2[0xd] = 0;
    param_2[0xe] = 0;
    param_2[0xf] = 0;
    FUN_14007d180(local_60,'\x01',"RIGHT",pcVar38);
    FUN_14005fa20(ppuVar44,param_2,local_168,(ulonglong)pcVar38);
    *(undefined8 *)(param_2 + 8) = uVar26;
    iVar36 = (int)plVar18[0x13];
    lVar19 = (longlong)iVar36;
    if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar36 + 1;
      lVar30 = plVar18[0x12];
      *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0x43;
      *(undefined4 *)(lVar30 + 4 + lVar19 * 0x18) = (undefined4)local_a0;
      *(undefined1 (*) [16])(lVar30 + 8 + lVar19 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x43,(undefined4)local_a0,0,0);
    }
    puVar22 = local_70;
    lVar19 = plVar18[3];
    *(undefined1 *)(lVar19 + 0x1f) = 0;
    *(undefined4 *)(lVar19 + 0x28) = 0;
    iVar36 = FUN_14009ac40((longlong *)ppuVar44,(longlong)param_2,(longlong)&local_e0,
                           (undefined1 *)local_70,(int)local_68,(int)uVar32,plVar20,local_94);
    local_70 = (undefined8 *)CONCAT44(local_70._4_4_,iVar36);
    local_e4 = (int)local_80 + 0x7b;
    local_a8 = local_a8 & 0xffffffff00000000;
    if ((byte)local_e4 < 2) {
      iVar36 = FUN_14009ac40((longlong *)ppuVar44,(longlong)param_2,(longlong)local_168,
                             (undefined1 *)puVar22,local_90,(int)uVar32,plVar20,local_94);
      local_a8 = CONCAT44(local_a8._4_4_,iVar36);
    }
    FUN_14002fee0((int *)plVar20);
    pbVar1 = local_78;
    iVar36 = local_94;
    cVar10 = (char)local_80;
    if ((byte)(cVar10 + 0x79U) < 2) {
      iVar14 = local_94;
      iVar15 = local_94;
      if (cVar10 != -0x78) goto LAB_14008f4bf;
      if (*(short *)(local_78 + 2) < *(short *)(param_2 + 2)) {
        *(short *)(param_2 + 2) = *(short *)(local_78 + 2);
      }
      local_b0 = CONCAT44(local_b0._4_4_,local_94);
    }
    else {
      iVar14 = (int)plVar18[0x13];
      if (iVar14 < *(int *)((longlong)plVar18 + 0x9c)) {
        lVar30 = (longlong)iVar14;
        *(int *)(plVar18 + 0x13) = iVar14 + 1;
        lVar19 = plVar18[0x12];
        *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0xc;
        *(int *)(lVar19 + 4 + lVar30 * 0x18) = local_90;
        *(undefined4 *)(lVar19 + 8 + lVar30 * 0x18) = (undefined4)local_a8;
        *(undefined4 *)(lVar19 + 0xc + lVar30 * 0x18) = 0;
        *(undefined8 *)(lVar19 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        iVar14 = FUN_1400535b0((longlong)plVar18,0xc,local_90,(undefined4)local_a8,0);
      }
      iVar15 = (int)plVar18[0x13];
      if (iVar15 < *(int *)((longlong)plVar18 + 0x9c)) {
        lVar30 = (longlong)iVar15;
        *(int *)(plVar18 + 0x13) = iVar15 + 1;
        lVar19 = plVar18[0x12];
        *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0xe;
        *(undefined4 *)(lVar19 + 4 + lVar30 * 0x18) = (undefined4)local_a0;
        *(int *)(lVar19 + 8 + lVar30 * 0x18) = iVar36;
        *(undefined4 *)(lVar19 + 0xc + lVar30 * 0x18) = 0;
        *(undefined8 *)(lVar19 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        iVar15 = FUN_1400535b0((longlong)plVar18,0xe,(undefined4)local_a0,iVar36,0);
      }
      iVar28 = (int)plVar18[0x13];
      lVar19 = (longlong)iVar28;
      if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
        *(int *)(plVar18 + 0x13) = iVar28 + 1;
        lVar30 = plVar18[0x12];
        *(undefined8 *)(lVar30 + lVar19 * 0x18) = 0xb;
        *(int *)(lVar30 + 8 + lVar19 * 0x18) = iVar14;
        *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
        *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar18,0xb,0,iVar14,0);
      }
      sVar13 = *(short *)(param_2 + 2);
      sVar12 = *(short *)(pbVar1 + 2);
      iVar28 = (int)sVar13;
      iVar16 = (int)sVar12;
      cVar10 = (char)local_80;
      if (sVar13 < sVar12) {
        if (iVar16 <= iVar28 + 0x31) {
          if (iVar28 + 0x1f < iVar16) {
            sVar12 = sVar12 + 1;
          }
          else {
            sVar12 = (ushort)(byte)(&DAT_140105ab0)[iVar16 - iVar28] + sVar12;
          }
        }
      }
      else {
        sVar12 = sVar13;
        if (iVar28 <= iVar16 + 0x31) {
          if (iVar16 + 0x1f < iVar28) {
            sVar12 = sVar13 + 1;
          }
          else {
            sVar12 = (ushort)(byte)(&DAT_140105ab0)[iVar28 - iVar16] + sVar13;
          }
        }
      }
      *(short *)(param_2 + 2) = sVar12;
LAB_14008f4bf:
      local_b0 = CONCAT44(local_b0._4_4_,iVar15);
      iVar15 = (int)plVar18[0x13];
      if (iVar15 < *(int *)((longlong)plVar18 + 0x9c)) {
        lVar30 = (longlong)iVar15;
        *(int *)(plVar18 + 0x13) = iVar15 + 1;
        lVar19 = plVar18[0x12];
        *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0xc;
        *(int *)(lVar19 + 4 + lVar30 * 0x18) = (int)local_68;
        *(undefined4 *)(lVar19 + 8 + lVar30 * 0x18) = local_70._0_4_;
        *(undefined4 *)(lVar19 + 0xc + lVar30 * 0x18) = 0;
        *(undefined8 *)(lVar19 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        iVar15 = FUN_1400535b0((longlong)plVar18,0xc,(int)local_68,local_70._0_4_,0);
      }
      iVar28 = (int)plVar18[0x13];
      lVar19 = (longlong)iVar28;
      if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
        *(int *)(plVar18 + 0x13) = iVar28 + 1;
        lVar30 = plVar18[0x12];
        *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0xe;
        *(undefined4 *)(lVar30 + 4 + lVar19 * 0x18) = (undefined4)local_88;
        *(int *)(lVar30 + 8 + lVar19 * 0x18) = iVar36;
        *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
        *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar18,0xe,(undefined4)local_88,iVar36,0);
      }
      iVar36 = (int)plVar18[0x13];
      lVar19 = (longlong)iVar36;
      if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
        *(int *)(plVar18 + 0x13) = iVar36 + 1;
        lVar30 = plVar18[0x12];
        *(undefined8 *)(lVar30 + lVar19 * 0x18) = 0xb;
        *(int *)(lVar30 + 8 + lVar19 * 0x18) = iVar15;
        *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
        *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar18,0xb,0,iVar15,0);
      }
    }
    iVar36 = (int)plVar18[0x13];
    if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar30 = (longlong)iVar36;
      *(int *)(plVar18 + 0x13) = iVar36 + 1;
      lVar19 = plVar18[0x12];
      *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0xc;
      *(int *)(lVar19 + 4 + lVar30 * 0x18) = (int)local_68;
      *(undefined4 *)(lVar19 + 8 + lVar30 * 0x18) = local_70._0_4_;
      *(undefined4 *)(lVar19 + 0xc + lVar30 * 0x18) = 0;
      *(undefined8 *)(lVar19 + 0x10 + lVar30 * 0x18) = 0;
    }
    else {
      iVar36 = FUN_1400535b0((longlong)plVar18,0xc,(int)local_68,local_70._0_4_,0);
    }
    iVar28 = (int)plVar18[0x13];
    lVar19 = (longlong)iVar28;
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar30 = plVar18[0x12];
      *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0xe;
      *(undefined4 *)(lVar30 + 4 + lVar19 * 0x18) = (undefined4)local_88;
      *(int *)(lVar30 + 8 + lVar19 * 0x18) = iVar14;
      *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0xe,(undefined4)local_88,iVar14,0);
    }
    iVar28 = (int)plVar18[0x13];
    lVar19 = (longlong)iVar28;
    iVar16 = iVar36;
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar30 = plVar18[0x12];
      *(undefined8 *)(lVar30 + lVar19 * 0x18) = 0xb;
      *(uint *)(lVar30 + 8 + lVar19 * 0x18) = local_8c;
      *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
      if (cVar10 != -0x7a) goto LAB_14008f745;
LAB_14008f78a:
      iVar14 = (int)plVar18[0x13];
LAB_14008f794:
      if (iVar14 < *(int *)((longlong)plVar18 + 0x9c)) {
        *(int *)(plVar18 + 0x13) = iVar14 + 1;
        lVar19 = plVar18[0x12];
        lVar30 = (longlong)iVar14;
        *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0xc;
        *(int *)(lVar19 + 4 + lVar30 * 0x18) = local_90;
        *(undefined4 *)(lVar19 + 8 + lVar30 * 0x18) = (undefined4)local_a8;
        *(undefined4 *)(lVar19 + 0xc + lVar30 * 0x18) = 0;
        *(undefined8 *)(lVar19 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar18,0xc,local_90,(undefined4)local_a8,0);
      }
LAB_14008f8fc:
      local_68 = (int *)CONCAT44(local_68._4_4_,iVar36);
    }
    else {
      FUN_1400535b0((longlong)plVar18,0xb,0,local_8c,0);
      if (cVar10 == -0x7a) goto LAB_14008f78a;
LAB_14008f745:
      if (cVar10 != -0x78) {
        iVar16 = (int)plVar18[0x13];
        if (iVar16 < *(int *)((longlong)plVar18 + 0x9c)) {
          lVar30 = (longlong)iVar16;
          *(int *)(plVar18 + 0x13) = iVar16 + 1;
          lVar19 = plVar18[0x12];
          *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0xe;
          *(undefined4 *)(lVar19 + 4 + lVar30 * 0x18) = (undefined4)local_88;
          *(int *)(lVar19 + 8 + lVar30 * 0x18) = iVar14;
          *(undefined4 *)(lVar19 + 0xc + lVar30 * 0x18) = 0;
          *(undefined8 *)(lVar19 + 0x10 + lVar30 * 0x18) = 0;
        }
        else {
          iVar16 = FUN_1400535b0((longlong)plVar18,0xe,(undefined4)local_88,iVar14,0);
        }
        iVar14 = (int)plVar18[0x13];
        lVar19 = (longlong)iVar14;
        if (iVar14 < *(int *)((longlong)plVar18 + 0x9c)) {
          *(int *)(plVar18 + 0x13) = iVar14 + 1;
          lVar30 = plVar18[0x12];
          *(undefined8 *)(lVar30 + lVar19 * 0x18) = 0xb;
          *(uint *)(lVar30 + 8 + lVar19 * 0x18) = local_8c;
          *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
          *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar18,0xb,0,local_8c,0);
        }
        iVar14 = (int)plVar18[0x13];
        if ((byte)local_e4 < 2) goto LAB_14008f794;
        goto LAB_14008f8fc;
      }
      local_68 = (int *)CONCAT44(local_68._4_4_,iVar36 + 1);
      iVar14 = (int)plVar18[0x13];
    }
    iVar36 = (int)plVar18[0x13];
    lVar19 = (longlong)iVar36;
    if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar36 + 1;
      lVar30 = plVar18[0x12];
      *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0xe;
      *(undefined4 *)(lVar30 + 4 + lVar19 * 0x18) = (undefined4)local_a0;
      *(int *)(lVar30 + 8 + lVar19 * 0x18) = iVar15;
      *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0xe,(undefined4)local_a0,iVar15,0);
    }
    iVar36 = (int)plVar18[0x13];
    lVar19 = (longlong)iVar36;
    if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar36 + 1;
      lVar30 = plVar18[0x12];
      *(undefined8 *)(lVar30 + lVar19 * 0x18) = 0xb;
      *(uint *)(lVar30 + 8 + lVar19 * 0x18) = local_8c;
      *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0xb,0,local_8c,0);
    }
    iVar36 = (int)plVar18[0x13];
    if (*(char *)(*plVar18 + 99) == '\0') {
      iVar28 = iVar36 + -1;
      if (-1 < (int)local_120) {
        iVar28 = (int)local_120;
      }
      puVar24 = (undefined1 *)((longlong)iVar28 * 0x18 + plVar18[0x12]);
    }
    else {
      puVar24 = &DAT_14011eb68;
    }
    *(int *)(puVar24 + 8) = iVar36;
    if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar30 = (longlong)iVar36;
      *(int *)(plVar18 + 0x13) = iVar36 + 1;
      lVar19 = plVar18[0x12];
      *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0xe;
      *(undefined4 *)(lVar19 + 4 + lVar30 * 0x18) = (undefined4)local_88;
      *(undefined4 *)(lVar19 + 8 + lVar30 * 0x18) = (undefined4)local_b0;
      *(undefined4 *)(lVar19 + 0xc + lVar30 * 0x18) = 0;
      *(undefined8 *)(lVar19 + 0x10 + lVar30 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0xe,(undefined4)local_88,(undefined4)local_b0,0);
    }
    iVar36 = (int)plVar18[0x13];
    lVar19 = (longlong)iVar36;
    if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar36 + 1;
      lVar30 = plVar18[0x12];
      *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0xe;
      *(undefined4 *)(lVar30 + 4 + lVar19 * 0x18) = (undefined4)local_a0;
      *(int *)(lVar30 + 8 + lVar19 * 0x18) = iVar15;
      *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0xe,(undefined4)local_a0,iVar15,0);
    }
    uVar43 = local_130;
    plVar20 = (longlong *)plVar18[3];
    if (*(int *)((longlong)plVar20 + 0x44) + (int)plVar20[9] < 0) {
      FUN_14007fcb0(plVar20,(longlong)plVar18,1 - (uint)local_b8);
    }
    else {
      *(int *)(plVar20[10] + (longlong)(int)(1 - (uint)local_b8) * 4) = (int)plVar18[0x13];
    }
    FUN_140073cc0(plVar18,0x57,0,0,0,plVar25,0xfffffff1);
    FUN_140073cc0(plVar18,0x58,(undefined4)local_d4,(undefined4)local_15c,(int)local_140,local_128,
                  0xfffffff7);
    uVar32 = local_b8;
    iVar36 = (int)plVar18[0x13];
    lVar19 = (longlong)iVar36;
    if (0 < lVar19) {
      *(undefined2 *)(plVar18[0x12] + -0x16 + lVar19 * 0x18) = 1;
    }
    if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar36 + 1;
      lVar30 = plVar18[0x12];
      *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0x10;
      *(undefined4 *)(lVar30 + 4 + lVar19 * 0x18) = local_68._0_4_;
      *(int *)(lVar30 + 8 + lVar19 * 0x18) = iVar16;
      *(int *)(lVar30 + 0xc + lVar19 * 0x18) = iVar14;
      *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x10,local_68._0_4_,iVar16,iVar14);
    }
    ppuVar44 = local_60;
    pbVar1 = local_78;
    plVar20 = (longlong *)plVar18[3];
    if (*(int *)((longlong)plVar20 + 0x44) + (int)plVar20[9] < 0) {
      FUN_14007fcb0(plVar20,(longlong)plVar18,-(int)uVar32);
    }
    else {
      *(int *)(plVar20[10] + (longlong)-(int)uVar32 * 4) = (int)plVar18[0x13];
    }
    if (*(undefined8 **)(param_2 + 0x50) != (undefined8 *)0x0) {
      FUN_140050200(uVar43,*(undefined8 **)(param_2 + 0x50),1);
    }
    *(byte **)(param_2 + 0x50) = pbVar1;
    *(byte **)(pbVar1 + 0x58) = param_2;
    if (*(int **)(pbVar1 + 0x48) != (int *)0x0) {
      FUN_140055d40(uVar43,*(int **)(pbVar1 + 0x48));
    }
    pbVar1[0x48] = 0;
    pbVar1[0x49] = 0;
    pbVar1[0x4a] = 0;
    pbVar1[0x4b] = 0;
    pbVar1[0x4c] = 0;
    pbVar1[0x4d] = 0;
    pbVar1[0x4e] = 0;
    pbVar1[0x4f] = 0;
    iVar36 = *(int *)(ppuVar44 + 0x23);
    if (iVar36 == 0) {
      uVar17 = 0;
    }
    else {
      plVar18 = (longlong *)ppuVar44[2];
      if (iVar36 < 0) {
        iVar36 = (int)plVar18[0x13] + -1;
      }
      if (*(char *)(*plVar18 + 99) == '\0') {
        puVar24 = (undefined1 *)((longlong)iVar36 * 0x18 + plVar18[0x12]);
      }
      else {
        puVar24 = &DAT_14011eb68;
      }
      uVar17 = *(undefined4 *)(puVar24 + 8);
    }
    *(undefined4 *)(ppuVar44 + 0x23) = uVar17;
    pbVar41 = (byte *)(ulonglong)(*(int *)(ppuVar44 + 6) != 0);
    goto LAB_140090d4d;
  }
  if (*(longlong *)(pbVar1 + 0x50) == 0) {
    FUN_14007d180(param_1,'\x01',"COMPOUND QUERY",param_4);
    FUN_14007d180(param_1,'\x01',"LEFT-MOST SUBQUERY",param_4);
  }
  bVar9 = *param_2;
  if ((bVar9 == 0x85) || (bVar9 == 0x87)) {
    if (bVar11 == 1) {
      uVar34 = local_118._4_4_;
    }
    else {
      uVar34 = *(uint *)((longlong)param_1 + 0x34);
      *(uint *)((longlong)param_1 + 0x34) = uVar34 + 1;
      iVar36 = (int)plVar18[0x13];
      if (iVar36 < *(int *)((longlong)plVar18 + 0x9c)) {
        lVar30 = (longlong)iVar36;
        *(int *)(plVar18 + 0x13) = iVar36 + 1;
        lVar19 = plVar18[0x12];
        *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0x73;
        *(uint *)(lVar19 + 4 + lVar30 * 0x18) = uVar34;
        *(undefined1 (*) [16])(lVar19 + 8 + lVar30 * 0x18) = (undefined1  [16])0x0;
      }
      else {
        param_4 = 0;
        iVar36 = FUN_1400535b0((longlong)plVar18,0x73,uVar34,0,0);
      }
      *(int *)(param_2 + 0x14) = iVar36;
      pbVar41 = param_2;
      do {
        pbVar31 = pbVar41;
        pbVar41 = *(byte **)(pbVar31 + 0x58);
      } while (pbVar41 != (byte *)0x0);
      pbVar31 = pbVar31 + 4;
      *pbVar31 = *pbVar31 | 0x20;
    }
    puVar22 = local_70;
    local_e0._0_1_ = 1;
    local_d8 = 0;
    local_c8 = 0;
    local_d4 = 0;
    local_dc = uVar34;
    uVar43 = FUN_14005fa20(local_60,pbVar1,(byte *)&local_e0,param_4);
    ppuVar44 = local_60;
    uVar35 = (uint)uVar43;
    if (uVar35 != 0) {
LAB_14008f45a:
      pbVar41 = (byte *)(ulonglong)uVar35;
      local_70 = puVar22;
      goto LAB_14008f45d;
    }
    param_2[0x50] = 0;
    param_2[0x51] = 0;
    param_2[0x52] = 0;
    param_2[0x53] = 0;
    param_2[0x54] = 0;
    param_2[0x55] = 0;
    param_2[0x56] = 0;
    param_2[0x57] = 0;
    uVar26 = *(undefined8 *)(param_2 + 0x60);
    param_2[0x60] = 0;
    param_2[0x61] = 0;
    param_2[0x62] = 0;
    param_2[99] = 0;
    param_2[100] = 0;
    param_2[0x65] = 0;
    param_2[0x66] = 0;
    param_2[0x67] = 0;
    local_e0 = CONCAT31(local_e0._1_3_,(*param_2 == 0x87) + '\x01');
    bVar9 = *param_2 + 0x7a;
    if (bVar9 < 3) {
      pcVar38 = (&PTR_s_UNION_ALL_140108da0)[bVar9];
    }
    else {
      pcVar38 = "UNION";
    }
    FUN_14007d180(local_60,'\x01',"%s USING TEMP B-TREE",pcVar38);
    uVar43 = FUN_14005fa20(ppuVar44,param_2,(byte *)&local_e0,(ulonglong)pcVar38);
    pbVar41 = (byte *)(uVar43 & 0xffffffff);
    local_68 = *(int **)(param_2 + 0x50);
    *(byte **)(param_2 + 0x50) = pbVar1;
    param_2[0x48] = 0;
    param_2[0x49] = 0;
    param_2[0x4a] = 0;
    param_2[0x4b] = 0;
    param_2[0x4c] = 0;
    param_2[0x4d] = 0;
    param_2[0x4e] = 0;
    param_2[0x4f] = 0;
    if (*param_2 == 0x85) {
      sVar13 = *(short *)(param_2 + 2);
      sVar12 = *(short *)(pbVar1 + 2);
      iVar36 = (int)sVar13;
      iVar14 = (int)sVar12;
      if (sVar13 < sVar12) {
        if (iVar36 + 0x31 < iVar14) {
          sVar13 = sVar12;
        }
        else if (iVar36 + 0x1f < iVar14) {
          sVar13 = sVar12 + 1;
        }
        else {
          sVar13 = (ushort)(byte)(&DAT_140105ab0)[iVar14 - iVar36] + sVar12;
        }
      }
      else if (iVar36 <= iVar14 + 0x31) {
        if (iVar14 + 0x1f < iVar36) {
          sVar13 = sVar13 + 1;
        }
        else {
          sVar13 = (ushort)(byte)(&DAT_140105ab0)[iVar36 - iVar14] + sVar13;
        }
      }
      *(short *)(param_2 + 2) = sVar13;
    }
    if (*(char **)(param_2 + 0x60) != (char *)0x0) {
      FUN_14004fd70(local_88,*(char **)(param_2 + 0x60));
    }
    ppuVar44 = local_60;
    *(undefined8 *)(param_2 + 0x60) = uVar26;
    param_2[8] = 0;
    param_2[9] = 0;
    param_2[10] = 0;
    param_2[0xb] = 0;
    param_2[0xc] = 0;
    param_2[0xd] = 0;
    param_2[0xe] = 0;
    param_2[0xf] = 0;
    if ((bVar11 != 1) && (*(char *)(local_88 + 99) == '\0')) {
      uVar35 = *(int *)((longlong)local_60 + 0x44) - 1;
      uVar33 = *(int *)((longlong)local_60 + 0x44) - 2;
      *(uint *)((longlong)local_60 + 0x44) = uVar33;
      local_78 = pbVar41;
      FUN_1400913d0((ulonglong *)local_60,(longlong)param_2,uVar35);
      FUN_1400534d0((longlong)plVar18,0x26,uVar34,uVar35);
      pbVar41 = local_78;
      lVar19 = plVar18[0x13];
      FUN_1400953b0((ulonglong *)ppuVar44,(longlong)param_2,uVar34,(longlong *)0x0,0,
                    (byte *)&local_118,uVar33,uVar35);
      FUN_14007a1f0((longlong)plVar18,uVar33);
      FUN_1400534d0((longlong)plVar18,5,uVar34,(int)lVar19);
      FUN_14007a1f0((longlong)plVar18,uVar35);
      FUN_1400534d0((longlong)plVar18,0x78,uVar34,0);
    }
    puVar22 = local_70;
    piVar42 = local_68;
  }
  else if (bVar9 == 0x86) {
    local_e0 = 0;
    *(undefined8 *)(pbVar1 + 8) = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)(pbVar1 + 0x60) = *(undefined8 *)(param_2 + 0x60);
    uVar43 = FUN_14005fa20((undefined **)param_1,pbVar1,(byte *)&local_118,param_4);
    pbVar1[0x60] = 0;
    pbVar1[0x61] = 0;
    pbVar1[0x62] = 0;
    pbVar1[99] = 0;
    pbVar1[100] = 0;
    pbVar1[0x65] = 0;
    pbVar1[0x66] = 0;
    pbVar1[0x67] = 0;
    if ((int)uVar43 != 0) {
      pbVar41 = (byte *)(uVar43 & 0xffffffff);
      goto LAB_14008f45d;
    }
    param_2[0x50] = 0;
    param_2[0x51] = 0;
    param_2[0x52] = 0;
    param_2[0x53] = 0;
    param_2[0x54] = 0;
    param_2[0x55] = 0;
    param_2[0x56] = 0;
    param_2[0x57] = 0;
    iVar36 = *(int *)(pbVar1 + 8);
    *(undefined8 *)(param_2 + 8) = *(undefined8 *)(pbVar1 + 8);
    if (iVar36 == 0) {
      iVar36 = 0;
    }
    else {
      iVar36 = FUN_140073be0((longlong)plVar18,0x14,iVar36);
      uVar34 = *(uint *)(param_2 + 0xc);
      param_4 = (ulonglong)uVar34;
      if (uVar34 != 0) {
        param_4 = (ulonglong)(uVar34 + 1);
        FUN_140053550((longlong)plVar18,0x9e,*(undefined4 *)(param_2 + 8),uVar34 + 1,uVar34);
      }
    }
    ppuVar44 = local_60;
    FUN_14007d180(local_60,'\x01',"UNION ALL",param_4);
    uVar43 = FUN_14005fa20(ppuVar44,param_2,(byte *)&local_118,param_4);
    puVar22 = local_70;
    pbVar41 = (byte *)(uVar43 & 0xffffffff);
    piVar42 = *(int **)(param_2 + 0x50);
    *(byte **)(param_2 + 0x50) = pbVar1;
    sVar13 = *(short *)(param_2 + 2);
    sVar12 = *(short *)(pbVar1 + 2);
    iVar14 = (int)sVar13;
    iVar15 = (int)sVar12;
    if (sVar13 < sVar12) {
      if (iVar14 + 0x31 < iVar15) {
        sVar13 = sVar12;
      }
      else if (iVar14 + 0x1f < iVar15) {
        sVar13 = sVar12 + 1;
      }
      else {
        sVar13 = (ushort)(byte)(&DAT_140105ab0)[iVar15 - iVar14] + sVar12;
      }
    }
    else if (iVar14 <= iVar15 + 0x31) {
      if (iVar15 + 0x1f < iVar14) {
        sVar13 = sVar13 + 1;
      }
      else {
        sVar13 = (ushort)(byte)(&DAT_140105ab0)[iVar14 - iVar15] + sVar13;
      }
    }
    *(short *)(param_2 + 2) = sVar13;
    if (*(longlong *)(param_2 + 0x60) != 0) {
      uVar26 = FUN_140089ee0(*(char **)(*(longlong *)(param_2 + 0x60) + 0x10),(int *)&local_e0);
      if ((0 < (int)local_e0 & (byte)uVar26) == 1) {
        sVar13 = *(short *)(param_2 + 2);
        iVar14 = FUN_140042b90((ulonglong)local_e0);
        puVar22 = local_70;
        if ((short)iVar14 < sVar13) {
          *(short *)(param_2 + 2) = (short)iVar14;
        }
      }
    }
    if (iVar36 != 0) {
      iVar14 = (int)plVar18[0x13];
      if (*(char *)(*plVar18 + 99) == '\0') {
        iVar15 = iVar14 + -1;
        if (-1 < iVar36) {
          iVar15 = iVar36;
        }
        *(int *)((longlong)iVar15 * 0x18 + plVar18[0x12] + 8) = iVar14;
      }
      else {
        DAT_14011eb70 = iVar14;
      }
    }
  }
  else {
    iVar36 = *(int *)((longlong)param_1 + 0x34);
    *(int *)((longlong)param_1 + 0x34) = iVar36 + 2;
    iVar14 = (int)plVar18[0x13];
    if (iVar14 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar30 = (longlong)iVar14;
      *(int *)(plVar18 + 0x13) = iVar14 + 1;
      lVar19 = plVar18[0x12];
      *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0x73;
      *(int *)(lVar19 + 4 + lVar30 * 0x18) = iVar36;
      *(undefined1 (*) [16])(lVar19 + 8 + lVar30 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      param_4 = 0;
      iVar14 = FUN_1400535b0((longlong)plVar18,0x73,iVar36,0,0);
    }
    puVar22 = local_70;
    uVar34 = iVar36 + 1;
    *(int *)(param_2 + 0x14) = iVar14;
    pbVar41 = param_2;
    do {
      pbVar31 = pbVar41;
      pbVar41 = *(byte **)(pbVar31 + 0x58);
    } while (pbVar41 != (byte *)0x0);
    pbVar31 = pbVar31 + 4;
    *pbVar31 = *pbVar31 | 0x20;
    local_e0 = CONCAT31(local_e0._1_3_,1);
    local_d8 = 0;
    local_c8 = 0;
    local_d4 = 0;
    local_dc = iVar36;
    uVar43 = FUN_14005fa20(local_60,pbVar1,(byte *)&local_e0,param_4);
    uVar35 = (uint)uVar43;
    if (uVar35 != 0) goto LAB_14008f45a;
    iVar14 = (int)plVar18[0x13];
    if (iVar14 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar30 = (longlong)iVar14;
      *(int *)(plVar18 + 0x13) = iVar14 + 1;
      lVar19 = plVar18[0x12];
      *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0x73;
      *(uint *)(lVar19 + 4 + lVar30 * 0x18) = uVar34;
      *(undefined1 (*) [16])(lVar19 + 8 + lVar30 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      iVar14 = FUN_1400535b0((longlong)plVar18,0x73,uVar34,0,0);
    }
    ppuVar44 = local_60;
    *(int *)(param_2 + 0x18) = iVar14;
    param_2[0x50] = 0;
    param_2[0x51] = 0;
    param_2[0x52] = 0;
    param_2[0x53] = 0;
    param_2[0x54] = 0;
    param_2[0x55] = 0;
    param_2[0x56] = 0;
    param_2[0x57] = 0;
    uVar26 = *(undefined8 *)(param_2 + 0x60);
    param_2[0x60] = 0;
    param_2[0x61] = 0;
    param_2[0x62] = 0;
    param_2[99] = 0;
    param_2[100] = 0;
    param_2[0x65] = 0;
    param_2[0x66] = 0;
    param_2[0x67] = 0;
    local_80 = CONCAT44(local_80._4_4_,uVar34);
    if ((byte)(*param_2 + 0x7a) < 3) {
      pcVar38 = (&PTR_s_UNION_ALL_140108da0)[(byte)(*param_2 + 0x7a)];
    }
    else {
      pcVar38 = "UNION";
    }
    local_dc = uVar34;
    FUN_14007d180(local_60,'\x01',"%s USING TEMP B-TREE",pcVar38);
    uVar43 = FUN_14005fa20(ppuVar44,param_2,(byte *)&local_e0,(ulonglong)pcVar38);
    pbVar41 = (byte *)(uVar43 & 0xffffffff);
    piVar42 = *(int **)(param_2 + 0x50);
    *(byte **)(param_2 + 0x50) = pbVar1;
    if (*(short *)(pbVar1 + 2) < *(short *)(param_2 + 2)) {
      *(short *)(param_2 + 2) = *(short *)(pbVar1 + 2);
    }
    if (*(char **)(param_2 + 0x60) != (char *)0x0) {
      FUN_14004fd70(local_88,*(char **)(param_2 + 0x60));
    }
    ppuVar44 = local_60;
    *(undefined8 *)(param_2 + 0x60) = uVar26;
    if ((int)uVar43 == 0) {
      uVar34 = *(int *)((longlong)local_60 + 0x44) - 1;
      uVar35 = *(int *)((longlong)local_60 + 0x44) - 2;
      *(uint *)((longlong)local_60 + 0x44) = uVar35;
      local_78 = pbVar41;
      local_68 = piVar42;
      FUN_1400913d0((ulonglong *)local_60,(longlong)param_2,uVar34);
      FUN_1400534d0((longlong)plVar18,0x26,iVar36,uVar34);
      if (*(char *)((longlong)ppuVar44 + 0x1f) == '\0') {
        iVar14 = *(int *)(ppuVar44 + 7) + 1;
        *(int *)(ppuVar44 + 7) = iVar14;
      }
      else {
        bVar11 = *(char *)((longlong)ppuVar44 + 0x1f) - 1;
        *(byte *)((longlong)ppuVar44 + 0x1f) = bVar11;
        iVar14 = *(int *)((longlong)ppuVar44 + (ulonglong)bVar11 * 4 + 200);
      }
      uVar17 = FUN_1400534d0((longlong)plVar18,0x84,iVar36,iVar14);
      local_a0 = CONCAT44(local_a0._4_4_,uVar17);
      FUN_140011af0(plVar18,0x1e,(undefined4)local_80,uVar35,iVar14,0);
      pbVar41 = local_78;
      if (iVar14 != 0) {
        bVar11 = *(byte *)((longlong)local_60 + 0x1f);
        if ((ulonglong)bVar11 < 8) {
          *(byte *)((longlong)local_60 + 0x1f) = bVar11 + 1;
          *(int *)((longlong)local_60 + (ulonglong)bVar11 * 4 + 200) = iVar14;
        }
      }
      FUN_1400953b0((ulonglong *)local_60,(longlong)param_2,iVar36,(longlong *)0x0,0,
                    (byte *)&local_118,uVar35,uVar34);
      FUN_14007a1f0((longlong)plVar18,uVar35);
      FUN_1400534d0((longlong)plVar18,5,iVar36,(undefined4)local_a0);
      FUN_14007a1f0((longlong)plVar18,uVar34);
      FUN_1400534d0((longlong)plVar18,0x78,(undefined4)local_80,0);
      FUN_1400534d0((longlong)plVar18,0x78,iVar36,0);
      piVar42 = local_68;
    }
    puVar22 = local_70;
  }
  param_1 = (ulonglong *)local_60;
  if (*(longlong *)(param_2 + 0x58) == 0) {
    iVar36 = *(int *)(local_60 + 0x23);
    if (iVar36 == 0) {
      uVar17 = 0;
    }
    else {
      plVar20 = (longlong *)local_60[2];
      if (iVar36 < 0) {
        iVar36 = (int)plVar20[0x13] + -1;
      }
      if (*(char *)(*plVar20 + 99) == '\0') {
        puVar24 = (undefined1 *)((longlong)iVar36 * 0x18 + plVar20[0x12]);
      }
      else {
        puVar24 = &DAT_14011eb68;
      }
      uVar17 = *(undefined4 *)(puVar24 + 8);
    }
    *(undefined4 *)(local_60 + 0x23) = uVar17;
  }
  goto LAB_140090784;
  while( true ) {
    *(short *)(pbVar41 + 2) = (short)uVar34;
    pbVar41 = *(byte **)(pbVar41 + 0x58);
    if (pbVar41 == (byte *)0x0) break;
LAB_14008e8b0:
    FUN_1400953b0((ulonglong *)local_60,(longlong)pbVar41,-1,(longlong *)0x0,0,(byte *)&local_118,1,
                  1);
    if (lVar19 != 0) break;
  }
  pbVar41 = (byte *)0x0;
LAB_14008f45d:
  *(ulonglong *)((longlong)local_70 + 0xc) = CONCAT44(uStack_108,uStack_10c);
  goto LAB_140090d4d;
  while (lVar19 = lVar19 + 0x70, (longlong)*piVar42 * 0x70 != lVar19) {
LAB_14008e9a0:
    if ((*(byte *)((longlong)piVar42 + lVar19 + 0x48) & 0x20) != 0) {
      local_94 = *(int *)((longlong)piVar42 + lVar19 + 0x4c);
      goto LAB_14008fccd;
    }
  }
LAB_14008e9b4:
  local_94 = 0;
LAB_14008fccd:
  local_68 = *(int **)(param_2 + 0x48);
  local_dc = *(uint *)((longlong)param_1 + 0x34);
  local_80 = (ulonglong)local_dc;
  iVar14 = local_dc + 1;
  *(int *)((longlong)param_1 + 0x34) = iVar14;
  local_b8 = CONCAT44(local_b8._4_4_,iVar36);
  if (*param_2 == 0x85) {
    cVar10 = '\x06' - (local_68 == (int *)0x0);
    *(uint *)((longlong)param_1 + 0x34) = local_dc + 2;
  }
  else {
    iVar14 = 0;
    cVar10 = (local_68 == (int *)0x0) + '\a';
  }
  local_e0 = CONCAT31(local_e0._1_3_,cVar10);
  local_d8 = 0;
  local_c8 = 0;
  local_d4 = 0;
  uVar34 = (int)param_1[7] + 1;
  *(uint *)(param_1 + 7) = uVar34;
  iVar36 = (int)plVar20[0x13];
  lVar19 = (longlong)iVar36;
  if (iVar36 < *(int *)((longlong)plVar20 + 0x9c)) {
    *(int *)(plVar20 + 0x13) = iVar36 + 1;
    lVar30 = plVar20[0x12];
    *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0x77;
    *(int *)(lVar30 + 4 + lVar19 * 0x18) = local_94;
    *(uint *)(lVar30 + 8 + lVar19 * 0x18) = uVar34;
    *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = local_78._0_4_;
    *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
    if (local_68 != (int *)0x0) goto LAB_14008fd9d;
LAB_14008fe15:
    iVar36 = (int)plVar20[0x13];
    lVar19 = (longlong)iVar36;
    if (iVar36 < *(int *)((longlong)plVar20 + 0x9c)) {
      *(int *)(plVar20 + 0x13) = iVar36 + 1;
      lVar30 = plVar20[0x12];
      *(undefined4 *)(lVar30 + lVar19 * 0x18) = 0x73;
      *(int *)(lVar30 + 4 + lVar19 * 0x18) = (int)local_80;
      *(undefined4 *)(lVar30 + 8 + lVar19 * 0x18) = local_78._0_4_;
      *(undefined4 *)(lVar30 + 0xc + lVar19 * 0x18) = 0;
      *(undefined8 *)(lVar30 + 0x10 + lVar19 * 0x18) = 0;
    }
    else {
      uVar43 = (ulonglong)local_78 & 0xffffffff;
      FUN_1400535b0((longlong)plVar20,0x73,(int)local_80,local_78._0_4_,0);
    }
  }
  else {
    uVar43 = (ulonglong)uVar34;
    FUN_1400535b0((longlong)plVar20,0x77,local_94,uVar34,local_78._0_4_);
    if (local_68 == (int *)0x0) goto LAB_14008fe15;
LAB_14008fd9d:
    plVar25 = FUN_14009a990(param_1,(longlong)param_2);
    uVar43 = (ulonglong)(*local_68 + 2U);
    FUN_140073cc0(plVar20,0x73,(int)local_80,*local_68 + 2U,0,plVar25,0xfffffff7);
    local_c0 = local_68;
  }
  local_a0 = uVar26;
  if (iVar14 == 0) {
    uVar35 = *(uint *)(param_2 + 4);
  }
  else {
    iVar36 = (int)plVar20[0x13];
    if (iVar36 < *(int *)((longlong)plVar20 + 0x9c)) {
      lVar30 = (longlong)iVar36;
      *(int *)(plVar20 + 0x13) = iVar36 + 1;
      lVar19 = plVar20[0x12];
      *(undefined4 *)(lVar19 + lVar30 * 0x18) = 0x73;
      *(int *)(lVar19 + 4 + lVar30 * 0x18) = iVar14;
      *(undefined1 (*) [16])(lVar19 + 8 + lVar30 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      uVar43 = 0;
      iVar36 = FUN_1400535b0((longlong)plVar20,0x73,iVar14,0,0);
    }
    *(int *)(param_2 + 0x14) = iVar36;
    uVar35 = *(uint *)(param_2 + 4) | 0x20;
    *(uint *)(param_2 + 4) = uVar35;
  }
  ppuVar44 = local_60;
  param_2[0x48] = 0;
  param_2[0x49] = 0;
  param_2[0x4a] = 0;
  param_2[0x4b] = 0;
  param_2[0x4c] = 0;
  param_2[0x4d] = 0;
  param_2[0x4e] = 0;
  param_2[0x4f] = 0;
  pbVar1 = param_2;
  do {
    pbVar41 = pbVar1;
    if ((uVar35 & 8) != 0) {
      FUN_1400117e0((longlong *)local_60);
      goto LAB_140090497;
    }
    *pbVar41 = 0x86;
    pbVar1 = *(byte **)(pbVar41 + 0x50);
    uVar35 = *(uint *)(pbVar1 + 4);
  } while ((uVar35 & 0x2000) != 0);
  pbVar1[0x58] = 0;
  pbVar1[0x59] = 0;
  pbVar1[0x5a] = 0;
  pbVar1[0x5b] = 0;
  pbVar1[0x5c] = 0;
  pbVar1[0x5d] = 0;
  pbVar1[0x5e] = 0;
  pbVar1[0x5f] = 0;
  FUN_14007d180(local_60,'\x01',"SETUP",uVar43);
  uVar43 = FUN_14005fa20(ppuVar44,pbVar1,(byte *)&local_e0,uVar43);
  *(byte **)(pbVar1 + 0x58) = param_2;
  if ((int)uVar43 == 0) {
    uVar40 = (undefined4)local_80;
    uVar17 = FUN_1400534d0((longlong)plVar20,0x26,uVar40,(uint)local_b8);
    local_78 = (byte *)CONCAT44(local_78._4_4_,uVar17);
    FUN_140073be0((longlong)plVar20,0x86,local_94);
    if (local_68 == (int *)0x0) {
      FUN_1400534d0((longlong)plVar20,0x84,uVar40,uVar34);
    }
    else {
      FUN_140053550((longlong)plVar20,0x5c,uVar40,*local_68 + 1,uVar34);
    }
    FUN_140073be0((longlong)plVar20,0x80,uVar40);
    ppuVar44 = local_60;
    uVar35 = *(int *)((longlong)local_60 + 0x44) - 1;
    *(uint *)((longlong)local_60 + 0x44) = uVar35;
    FUN_14009abc0((longlong)plVar20,local_90,uVar35);
    uVar43 = local_b8;
    uVar34 = (uint)local_b8;
    uVar32 = 0;
    FUN_1400953b0((ulonglong *)ppuVar44,(longlong)param_2,local_94,(longlong *)0x0,0,
                  (byte *)&local_118,uVar35,(uint)local_b8);
    if (local_8c != 0) {
      uVar32 = uVar43 & 0xffffffff;
      FUN_1400534d0((longlong)plVar20,0x3c,local_8c,uVar34);
    }
    FUN_14007a1f0((longlong)plVar20,uVar35);
    ppuVar44 = local_60;
    pbVar41[0x50] = 0;
    pbVar41[0x51] = 0;
    pbVar41[0x52] = 0;
    pbVar41[0x53] = 0;
    pbVar41[0x54] = 0;
    pbVar41[0x55] = 0;
    pbVar41[0x56] = 0;
    pbVar41[0x57] = 0;
    FUN_14007d180(local_60,'\x01',"RECURSIVE STEP",uVar32);
    FUN_14005fa20(ppuVar44,param_2,(byte *)&local_e0,uVar32);
    *(byte **)(pbVar41 + 0x50) = pbVar1;
    FUN_140074180((longlong)plVar20,local_78._0_4_);
    FUN_14007a1f0((longlong)plVar20,uVar34);
  }
LAB_140090497:
  param_1 = (ulonglong *)local_60;
  uVar26 = local_a0;
  if (*(int **)(param_2 + 0x48) != (int *)0x0) {
    FUN_140055d40((longlong)*local_60,*(int **)(param_2 + 0x48));
  }
  *(int **)(param_2 + 0x48) = local_68;
  *(undefined8 *)(param_2 + 0x60) = uVar26;
LAB_1400904c5:
  piVar42 = (int *)0x0;
  pbVar41 = (byte *)0x0;
  puVar22 = local_70;
LAB_140090784:
  uVar43 = local_88;
  if (*(int *)(param_1 + 6) == 0) {
    if ((param_2[4] & 0x20) != 0) {
      iVar36 = **(int **)(param_2 + 0x20);
      lVar19 = (longlong)iVar36 + 1;
      uVar32 = (ulonglong)(iVar36 + -7 + (int)lVar19 * 8);
      local_78 = pbVar41;
      local_68 = piVar42;
      plVar20 = FUN_14001cfd0(local_88,uVar32 + 0x28);
      if (plVar20 == (longlong *)0x0) {
        pbVar41 = (byte *)0x7;
        puVar22 = local_70;
        param_1 = (ulonglong *)local_60;
        piVar42 = local_68;
        if ((*(char *)(uVar43 + 99) == '\0') && (*(char *)(uVar43 + 100) == '\0')) {
          *(undefined1 *)(uVar43 + 99) = 1;
          if (0 < *(int *)(uVar43 + 0xe4)) {
            *(undefined4 *)(uVar43 + 0x198) = 1;
          }
          *(int *)(uVar43 + 0x1a0) = *(int *)(uVar43 + 0x1a0) + 1;
          *(undefined2 *)(uVar43 + 0x1a4) = 0;
          if (*(longlong *)(uVar43 + 0x160) != 0) {
            *(undefined4 *)(*(longlong *)(uVar43 + 0x160) + 0x18) = 7;
          }
        }
      }
      else {
        plVar20[3] = (longlong)(plVar20 + (longlong)iVar36 + 5);
        *(short *)((longlong)plVar20 + 6) = (short)iVar36;
        *(short *)(plVar20 + 1) = (short)lVar19;
        *(undefined1 *)((longlong)plVar20 + 4) = *(undefined1 *)(uVar43 + 0x60);
        plVar20[2] = uVar43;
        *(undefined4 *)plVar20 = 1;
        FUN_1400d1de0((undefined1 (*) [16])(plVar20 + 5),0,uVar32);
        piVar42 = local_68;
        puVar22 = local_70;
        pbVar41 = local_78;
        if (0 < iVar36) {
          lVar19 = 0;
          do {
            puVar22 = FUN_14009a930((ulonglong *)local_60,(longlong)param_2,(int)lVar19);
            plVar20[lVar19 + 4] = (longlong)puVar22;
            if (puVar22 == (undefined8 *)0x0) {
              plVar20[lVar19 + 4] = *(longlong *)(local_88 + 0x10);
            }
            lVar19 = lVar19 + 1;
            piVar42 = local_68;
            puVar22 = local_70;
            pbVar41 = local_78;
          } while (iVar36 != (int)lVar19);
        }
        do {
          lVar19 = (longlong)*(int *)(param_2 + 0x14);
          if (-1 < lVar19) {
            lVar30 = *plVar18;
            if (*(char *)(lVar30 + 99) == '\0') {
              lVar2 = plVar18[0x12];
              *(int *)(lVar2 + 8 + lVar19 * 0x18) = iVar36;
              *(int *)plVar20 = (int)*plVar20 + 1;
              lVar30 = lVar2 + lVar19 * 0x18;
              if (*(char *)(lVar2 + 1 + lVar19 * 0x18) == '\0') {
                *(longlong **)(lVar30 + 0x10) = plVar20;
                *(undefined1 *)(lVar30 + 1) = 0xf7;
              }
              else {
                FUN_1400537b0(plVar18,lVar30,plVar20,0xfffffff7);
              }
            }
            else {
              iVar14 = (int)*plVar20;
              DAT_14011eb70 = iVar36;
              *(int *)plVar20 = iVar14 + 1;
              if ((*(longlong *)(lVar30 + 0x300) == 0) && (*(int *)plVar20 = iVar14, iVar14 == 0)) {
                lVar19 = plVar20[2];
                if (lVar19 == 0) {
LAB_14009099b:
                  if (DAT_14011ca28 != 0) {
                    iVar14 = (*DAT_14011ca60)(plVar20);
                    DAT_14011e7a0 = DAT_14011e7a0 - iVar14;
                    DAT_14011e7e8 = DAT_14011e7e8 + -1;
                  }
                  (*DAT_14011ca50)(plVar20);
                }
                else if (*(longlong *)(lVar19 + 0x300) == 0) {
                  if (*(longlong **)(lVar19 + 0x1f0) <= plVar20) goto LAB_14009099b;
                  if (plVar20 < *(longlong **)(lVar19 + 0x1e0)) {
                    if (plVar20 < *(longlong **)(lVar19 + 0x1e8)) goto LAB_14009099b;
                    *plVar20 = *(longlong *)(lVar19 + 0x1c8);
                    *(longlong **)(lVar19 + 0x1c8) = plVar20;
                  }
                  else {
                    *plVar20 = *(longlong *)(lVar19 + 0x1d8);
                    *(longlong **)(lVar19 + 0x1d8) = plVar20;
                  }
                }
                else {
                  FUN_14001cf80(lVar19,(ulonglong)plVar20);
                }
              }
            }
            param_2[0x14] = 0xff;
            param_2[0x15] = 0xff;
            param_2[0x16] = 0xff;
            param_2[0x17] = 0xff;
            lVar19 = (longlong)*(int *)(param_2 + 0x18);
            if (-1 < lVar19) {
              lVar30 = *plVar18;
              if (*(char *)(lVar30 + 99) == '\0') {
                lVar2 = plVar18[0x12];
                *(int *)(lVar2 + 8 + lVar19 * 0x18) = iVar36;
                *(int *)plVar20 = (int)*plVar20 + 1;
                lVar30 = lVar2 + lVar19 * 0x18;
                if (*(char *)(lVar2 + 1 + lVar19 * 0x18) == '\0') {
                  *(longlong **)(lVar30 + 0x10) = plVar20;
                  *(undefined1 *)(lVar30 + 1) = 0xf7;
                }
                else {
                  FUN_1400537b0(plVar18,lVar30,plVar20,0xfffffff7);
                }
              }
              else {
                iVar14 = (int)*plVar20;
                DAT_14011eb70 = iVar36;
                *(int *)plVar20 = iVar14 + 1;
                if ((*(longlong *)(lVar30 + 0x300) == 0) && (*(int *)plVar20 = iVar14, iVar14 == 0))
                {
                  lVar19 = plVar20[2];
                  if (lVar19 == 0) {
LAB_140090a52:
                    if (DAT_14011ca28 != 0) {
                      iVar14 = (*DAT_14011ca60)(plVar20);
                      DAT_14011e7a0 = DAT_14011e7a0 - iVar14;
                      DAT_14011e7e8 = DAT_14011e7e8 + -1;
                    }
                    (*DAT_14011ca50)(plVar20);
                  }
                  else if (*(longlong *)(lVar19 + 0x300) == 0) {
                    if (*(longlong **)(lVar19 + 0x1f0) <= plVar20) goto LAB_140090a52;
                    if (plVar20 < *(longlong **)(lVar19 + 0x1e0)) {
                      if (plVar20 < *(longlong **)(lVar19 + 0x1e8)) goto LAB_140090a52;
                      *plVar20 = *(longlong *)(lVar19 + 0x1c8);
                      *(longlong **)(lVar19 + 0x1c8) = plVar20;
                    }
                    else {
                      *plVar20 = *(longlong *)(lVar19 + 0x1d8);
                      *(longlong **)(lVar19 + 0x1d8) = plVar20;
                    }
                  }
                  else {
                    FUN_14001cf80(lVar19,(ulonglong)plVar20);
                  }
                }
              }
              param_2[0x18] = 0xff;
              param_2[0x19] = 0xff;
              param_2[0x1a] = 0xff;
              param_2[0x1b] = 0xff;
            }
          }
          param_1 = (ulonglong *)local_60;
          param_2 = *(byte **)(param_2 + 0x50);
        } while (param_2 != (byte *)0x0);
        *(int *)plVar20 = (int)*plVar20 + -1;
        if ((int)*plVar20 == 0) {
          lVar19 = plVar20[2];
          if (lVar19 == 0) {
LAB_140090b7e:
            if (DAT_14011ca28 != 0) {
              iVar36 = (*DAT_14011ca60)(plVar20);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar36;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(plVar20);
          }
          else if (*(longlong *)(lVar19 + 0x300) == 0) {
            if (*(longlong **)(lVar19 + 0x1f0) <= plVar20) goto LAB_140090b7e;
            if (plVar20 < *(longlong **)(lVar19 + 0x1e0)) {
              if (plVar20 < *(longlong **)(lVar19 + 0x1e8)) goto LAB_140090b7e;
              *plVar20 = *(longlong *)(lVar19 + 0x1c8);
              *(longlong **)(lVar19 + 0x1c8) = plVar20;
            }
            else {
              *plVar20 = *(longlong *)(lVar19 + 0x1d8);
              *(longlong **)(lVar19 + 0x1d8) = plVar20;
            }
          }
          else {
            FUN_14001cf80(lVar19,(ulonglong)plVar20);
          }
        }
        else {
        }
      }
    }
  }
  *(ulonglong *)((longlong)puVar22 + 0xc) = CONCAT44(uStack_108,uStack_10c);
  if (piVar42 != (int *)0x0) {
    if ((undefined *)*param_1 == (undefined *)0x0) {
      puVar27 = (ulonglong *)FUN_140002c10(0x18);
    }
    else {
      puVar27 = FUN_14001cfd0((longlong)*param_1,0x18);
    }
    if (puVar27 == (ulonglong *)0x0) {
      FUN_140050200((longlong)*param_1,(undefined8 *)piVar42,1);
    }
    else {
      *puVar27 = (ulonglong)param_1[0x30];
      param_1[0x30] = (ulonglong)puVar27;
      puVar27[1] = (ulonglong)piVar42;
      puVar27[2] = (ulonglong)FUN_14004ff70;
    }
  }
LAB_140090d4d:
  return (ulonglong)pbVar41 & 0xffffffff;
}

