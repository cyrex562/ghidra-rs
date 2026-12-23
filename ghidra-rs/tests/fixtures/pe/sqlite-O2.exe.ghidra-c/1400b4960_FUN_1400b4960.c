
void FUN_1400b4960(longlong *param_1,longlong param_2,longlong param_3,uint param_4)

{
  int *piVar1;
  int iVar2;
  undefined4 uVar3;
  undefined8 *puVar4;
  uint uVar5;
  char *pcVar6;
  longlong lVar7;
  int *piVar8;
  undefined8 *puVar9;
  undefined8 uVar10;
  longlong lVar11;
  uint uVar12;
  ulonglong uVar13;
  int iVar14;
  longlong lVar15;
  int iVar16;
  undefined8 local_1e8;
  undefined8 uStack_1e0;
  undefined8 local_1d8;
  undefined8 uStack_1d0;
  undefined8 local_1c8;
  longlong lStack_1c0;
  undefined8 local_1b8;
  undefined8 uStack_1b0;
  undefined8 local_1a8;
  undefined8 uStack_1a0;
  undefined8 local_198;
  undefined8 uStack_190;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined8 local_178;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  undefined8 uStack_150;
  int *local_148;
  undefined8 *puStack_140;
  undefined8 local_138;
  undefined8 uStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  longlong *local_e8;
  undefined8 uStack_e0;
  ulonglong local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  longlong local_b0;
  int *local_a8;
  longlong local_a0;
  longlong local_98;
  int *local_90;
  uint local_84;
  longlong local_80;
  longlong local_78;
  longlong *local_70;
  longlong local_68;
  longlong local_60;
  
  lVar11 = *param_1;
  local_80 = param_1[2];
  lVar15 = param_1[0x16];
  local_f8 = 0;
  uStack_f0 = 0;
  local_108 = 0;
  uStack_100 = 0;
  local_118 = 0;
  uStack_110 = 0;
  local_128 = 0;
  uStack_120 = 0;
  local_138 = 0;
  uStack_130 = 0;
  local_148 = (int *)0x0;
  puStack_140 = (undefined8 *)0x0;
  local_158 = 0;
  uStack_150 = 0;
  local_168 = 0;
  uStack_160 = 0;
  local_1e8 = 0;
  uStack_1e0 = 0;
  local_1d8 = 0;
  uStack_1d0 = 0;
  local_1c8 = 0;
  lStack_1c0 = 0;
  local_1b8 = 0;
  uStack_1b0 = 0;
  local_1a8 = 0;
  uStack_1a0 = 0;
  local_198 = 0;
  uStack_190 = 0;
  local_188 = 0;
  uStack_180 = 0;
  local_178 = 0;
  local_98 = param_2;
  local_84 = param_4;
  local_148 = (int *)FUN_14007f0d0(lVar11,*(int **)(lVar15 + 8),0);
  puStack_140 = &local_1e8;
  local_1e8 = CONCAT44(local_1e8._4_4_,1);
  uStack_1a0 = CONCAT44(0xffffffff,(undefined4)uStack_1a0);
  lStack_1c0 = param_3;
  FUN_140086490(param_1,(longlong)&local_168,0);
  if ((*(char *)(lVar11 + 99) == '\0') && ((int)param_1[6] == 0)) {
    FUN_14008cd90(param_1,(longlong)&local_168);
  }
  if (local_148 != (int *)0x0) {
    FUN_140055d40(lVar11,local_148);
  }
  local_a8 = *(int **)(lVar15 + 8);
  if (0 < *local_a8) {
    local_60 = *param_1;
    local_90 = local_a8 + 2;
    lVar7 = 0;
    piVar8 = (int *)0x0;
    local_a0 = lVar11;
    local_78 = param_3;
    local_70 = param_1;
    local_68 = lVar15;
    do {
      pcVar6 = *(char **)(local_90 + lVar7 * 8);
      local_b0 = lVar7;
      if (pcVar6 != (char *)0x0) {
        if (*pcVar6 != -0x4d) {
          if ((*pcVar6 != -0x74) || (**(char **)(pcVar6 + 0x18) != -0x4d)) {
            pcVar6 = FUN_14007fd20(local_60,pcVar6,0,(undefined8 *)0x0);
            if (piVar8 == (int *)0x0) {
              piVar8 = (int *)FUN_1400b0080(*param_1,pcVar6);
            }
            else {
              iVar14 = *piVar8;
              lVar11 = (longlong)iVar14;
              if (iVar14 < piVar8[1]) {
                *piVar8 = iVar14 + 1;
                piVar1 = piVar8 + lVar11 * 8 + 4;
                piVar1[0] = 0;
                piVar1[1] = 0;
                piVar1[2] = 0;
                piVar1[3] = 0;
                (piVar8 + lVar11 * 8 + 8)[0] = 0;
                (piVar8 + lVar11 * 8 + 8)[1] = 0;
                *(char **)(piVar8 + lVar11 * 8 + 2) = pcVar6;
              }
              else {
                piVar8 = FUN_1400b0150(*param_1,piVar8,pcVar6);
              }
            }
            piVar1 = local_90;
            if (*(char *)(local_60 + 99) == '\0') {
              puVar4 = *(undefined8 **)(local_90 + lVar7 * 8 + 2);
              if (puVar4 != (undefined8 *)0x0) {
                iVar14 = *piVar8;
                lVar11 = FUN_1400d1d60((longlong)puVar4);
                puVar9 = FUN_14001cfd0(local_60,lVar11 + 1U);
                if (puVar9 != (undefined8 *)0x0) {
                  FUN_1400d2d90(puVar9,puVar4,lVar11 + 1U);
                }
                *(undefined8 **)(piVar8 + (longlong)iVar14 * 8 + -4) = puVar9;
                piVar8[(longlong)iVar14 * 8 + -1] =
                     piVar8[(longlong)iVar14 * 8 + -1] & 0xfffffffcU | piVar1[lVar7 * 8 + 5] & 3U;
                param_3 = local_78;
                param_1 = local_70;
              }
            }
            goto LAB_1400b4ae0;
          }
          FUN_1400117e0(param_1);
        }
        if (0 < *(short *)(param_3 + 0x36)) {
          lVar15 = 0;
          lVar11 = 0;
          do {
            if ((*(byte *)(*(longlong *)(param_3 + 8) + 0x12 + lVar15) & 2) == 0) {
              puVar4 = *(undefined8 **)(*(longlong *)(param_3 + 8) + lVar15);
              if (puVar4 == (undefined8 *)0x0) {
                uVar13 = 0;
              }
              else {
                uVar5 = FUN_1400d1d60((longlong)puVar4);
                uVar13 = (ulonglong)(uVar5 & 0x3fffffff);
              }
              pcVar6 = (char *)FUN_14001cfd0(local_60,(ulonglong)((int)uVar13 + 0x49));
              if (pcVar6 != (char *)0x0) {
                pcVar6[0] = '\0';
                pcVar6[1] = '\0';
                pcVar6[2] = '\0';
                pcVar6[3] = '\0';
                pcVar6[4] = '\0';
                pcVar6[5] = '\0';
                pcVar6[6] = '\0';
                pcVar6[7] = '\0';
                pcVar6[8] = '\0';
                pcVar6[9] = '\0';
                pcVar6[10] = '\0';
                pcVar6[0xb] = '\0';
                pcVar6[0xc] = '\0';
                pcVar6[0xd] = '\0';
                pcVar6[0xe] = '\0';
                pcVar6[0xf] = '\0';
                pcVar6[0x30] = '\0';
                pcVar6[0x31] = '\0';
                pcVar6[0x32] = '\0';
                pcVar6[0x33] = '\0';
                pcVar6[0x34] = '\0';
                pcVar6[0x35] = '\0';
                pcVar6[0x36] = '\0';
                pcVar6[0x37] = '\0';
                pcVar6[0x38] = '\0';
                pcVar6[0x39] = '\0';
                pcVar6[0x3a] = '\0';
                pcVar6[0x3b] = '\0';
                pcVar6[0x3c] = '\0';
                pcVar6[0x3d] = '\0';
                pcVar6[0x3e] = '\0';
                pcVar6[0x3f] = '\0';
                pcVar6[0x20] = '\0';
                pcVar6[0x21] = '\0';
                pcVar6[0x22] = '\0';
                pcVar6[0x23] = '\0';
                pcVar6[0x24] = '\0';
                pcVar6[0x25] = '\0';
                pcVar6[0x26] = '\0';
                pcVar6[0x27] = '\0';
                pcVar6[0x28] = '\0';
                pcVar6[0x29] = '\0';
                pcVar6[0x2a] = '\0';
                pcVar6[0x2b] = '\0';
                pcVar6[0x2c] = '\0';
                pcVar6[0x2d] = '\0';
                pcVar6[0x2e] = '\0';
                pcVar6[0x2f] = '\0';
                pcVar6[0x10] = '\0';
                pcVar6[0x11] = '\0';
                pcVar6[0x12] = '\0';
                pcVar6[0x13] = '\0';
                pcVar6[0x14] = '\0';
                pcVar6[0x15] = '\0';
                pcVar6[0x16] = '\0';
                pcVar6[0x17] = '\0';
                pcVar6[0x18] = '\0';
                pcVar6[0x19] = '\0';
                pcVar6[0x1a] = '\0';
                pcVar6[0x1b] = '\0';
                pcVar6[0x1c] = '\0';
                pcVar6[0x1d] = '\0';
                pcVar6[0x1e] = '\0';
                pcVar6[0x1f] = '\0';
                pcVar6[0x40] = '\0';
                pcVar6[0x41] = '\0';
                pcVar6[0x42] = '\0';
                pcVar6[0x43] = '\0';
                pcVar6[0x44] = '\0';
                pcVar6[0x45] = '\0';
                pcVar6[0x46] = '\0';
                pcVar6[0x47] = '\0';
                *pcVar6 = ';';
                pcVar6[0x32] = -1;
                pcVar6[0x33] = -1;
                *(char **)(pcVar6 + 8) = pcVar6 + 0x48;
                if ((int)uVar13 == 0) {
                  uVar13 = 0;
                }
                else {
                  FUN_1400d2d90((undefined8 *)(pcVar6 + 0x48),puVar4,uVar13);
                }
                pcVar6[uVar13 + 0x48] = '\0';
                pcVar6[0x28] = '\x01';
                pcVar6[0x29] = '\0';
                pcVar6[0x2a] = '\0';
                pcVar6[0x2b] = '\0';
              }
              if (piVar8 == (int *)0x0) {
                piVar8 = (int *)FUN_1400b0080(*param_1,pcVar6);
              }
              else {
                iVar14 = *piVar8;
                lVar7 = (longlong)iVar14;
                if (iVar14 < piVar8[1]) {
                  *piVar8 = iVar14 + 1;
                  piVar1 = piVar8 + lVar7 * 8 + 4;
                  piVar1[0] = 0;
                  piVar1[1] = 0;
                  piVar1[2] = 0;
                  piVar1[3] = 0;
                  (piVar8 + lVar7 * 8 + 8)[0] = 0;
                  (piVar8 + lVar7 * 8 + 8)[1] = 0;
                  *(char **)(piVar8 + lVar7 * 8 + 2) = pcVar6;
                }
                else {
                  piVar8 = FUN_1400b0150(*param_1,piVar8,pcVar6);
                }
              }
              param_3 = local_78;
              if (*(char *)(local_60 + 99) == '\0') {
                iVar14 = *piVar8;
                puVar4 = *(undefined8 **)(*(longlong *)(local_78 + 8) + lVar15);
                if (puVar4 == (undefined8 *)0x0) {
                  puVar9 = (undefined8 *)0x0;
                }
                else {
                  lVar7 = FUN_1400d1d60((longlong)puVar4);
                  puVar9 = FUN_14001cfd0(local_60,lVar7 + 1U);
                  if (puVar9 == (undefined8 *)0x0) {
                    puVar9 = (undefined8 *)0x0;
                  }
                  else {
                    FUN_1400d2d90(puVar9,puVar4,lVar7 + 1U);
                  }
                }
                *(undefined8 **)(piVar8 + (longlong)iVar14 * 8 + -4) = puVar9;
                *(byte *)(piVar8 + (longlong)iVar14 * 8 + -1) =
                     *(byte *)(piVar8 + (longlong)iVar14 * 8 + -1) & 0xfc;
                param_3 = local_78;
                param_1 = local_70;
              }
            }
            lVar11 = lVar11 + 1;
            lVar15 = lVar15 + 0x18;
          } while (lVar11 < *(short *)(param_3 + 0x36));
        }
      }
LAB_1400b4ae0:
      lVar7 = local_b0 + 1;
    } while (lVar7 < *local_a8);
    if (piVar8 != (int *)0x0) {
      local_c8 = 0;
      uStack_d0 = 0;
      uStack_e0 = 0;
      local_b8 = 0;
      if (*(int *)(local_68 + 0xbc) == 0) {
        *(int *)(local_68 + 0xbc) = *piVar8;
        iVar14 = *(int *)((longlong)param_1 + 0x34);
        *(int *)((longlong)param_1 + 0x34) = iVar14 + 1;
        *(int *)(local_68 + 0xb8) = iVar14;
      }
      local_d8 = (ulonglong)local_84;
      uStack_c0 = 0x400;
      *(undefined1 *)((longlong)param_1 + 0xc4) = *(undefined1 *)(local_98 + 0x10);
      param_1[0x15] = param_3;
      local_e8 = param_1;
      uVar10 = FUN_140082d90(&local_e8,piVar8);
      if ((int)uVar10 == 0) {
        iVar14 = *piVar8;
        uVar5 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = (int)param_1[7] + iVar14 + 2;
        *(uint *)(local_68 + 0xc0) = uVar5;
        if ((longlong)iVar14 < 1) {
          iVar14 = 0;
        }
        else {
          lVar11 = 0;
          uVar12 = uVar5;
          do {
            FUN_140080140(param_1,*(byte **)((longlong)piVar8 + lVar11 + 8),uVar12);
            uVar12 = uVar12 + 1;
            lVar11 = lVar11 + 0x20;
          } while ((longlong)iVar14 * 0x20 != lVar11);
        }
        iVar16 = iVar14 + uVar5;
        iVar2 = *(int *)(local_80 + 0x98);
        lVar11 = (longlong)iVar2;
        if (iVar2 < *(int *)(local_80 + 0x9c)) {
          *(int *)(local_80 + 0x98) = iVar2 + 1;
          lVar15 = *(longlong *)(local_80 + 0x90);
          *(undefined4 *)(lVar15 + lVar11 * 0x18) = 0x5f;
          *(uint *)(lVar15 + 4 + lVar11 * 0x18) = uVar5;
          *(int *)(lVar15 + 8 + lVar11 * 0x18) = iVar14;
          *(int *)(lVar15 + 0xc + lVar11 * 0x18) = iVar16;
          *(undefined8 *)(lVar15 + 0x10 + lVar11 * 0x18) = 0;
        }
        else {
          FUN_1400535b0(local_80,0x5f,uVar5,iVar14,iVar16);
        }
        uVar3 = *(undefined4 *)(local_68 + 0xb8);
        iVar14 = iVar16 + 1;
        iVar2 = *(int *)(local_80 + 0x98);
        lVar11 = (longlong)iVar2;
        if (iVar2 < *(int *)(local_80 + 0x9c)) {
          *(int *)(local_80 + 0x98) = iVar2 + 1;
          lVar15 = *(longlong *)(local_80 + 0x90);
          *(undefined4 *)(lVar15 + lVar11 * 0x18) = 0x7d;
          *(undefined4 *)(lVar15 + 4 + lVar11 * 0x18) = uVar3;
          *(int *)(lVar15 + 8 + lVar11 * 0x18) = iVar14;
          *(undefined4 *)(lVar15 + 0xc + lVar11 * 0x18) = 0;
          *(undefined8 *)(lVar15 + 0x10 + lVar11 * 0x18) = 0;
        }
        else {
          FUN_1400535b0(local_80,0x7d,uVar3,iVar14,0);
        }
        uVar3 = *(undefined4 *)(local_68 + 0xb8);
        iVar2 = *(int *)(local_80 + 0x98);
        lVar11 = (longlong)iVar2;
        if (iVar2 < *(int *)(local_80 + 0x9c)) {
          *(int *)(local_80 + 0x98) = iVar2 + 1;
          lVar15 = *(longlong *)(local_80 + 0x90);
          *(undefined4 *)(lVar15 + lVar11 * 0x18) = 0x7e;
          *(undefined4 *)(lVar15 + 4 + lVar11 * 0x18) = uVar3;
          *(int *)(lVar15 + 8 + lVar11 * 0x18) = iVar16;
          *(int *)(lVar15 + 0xc + lVar11 * 0x18) = iVar14;
          *(undefined8 *)(lVar15 + 0x10 + lVar11 * 0x18) = 0;
        }
        else {
          FUN_1400535b0(local_80,0x7e,uVar3,iVar16,iVar14);
        }
        param_1 = local_70;
      }
      FUN_140055d40(local_a0,piVar8);
      *(undefined1 *)((longlong)param_1 + 0xc4) = 0;
      param_1[0x15] = 0;
    }
  }
  return;
}

