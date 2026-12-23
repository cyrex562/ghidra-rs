
undefined1 (*) [16]
FUN_1400b75d0(longlong *param_1,longlong param_2,longlong *param_3,longlong param_4)

{
  longlong *plVar1;
  short *psVar2;
  int *piVar3;
  ushort uVar4;
  byte bVar5;
  undefined1 uVar6;
  undefined2 uVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  undefined8 uVar11;
  longlong *plVar12;
  char *pcVar13;
  char *pcVar14;
  char *pcVar15;
  int *piVar16;
  undefined8 *puVar17;
  undefined8 *puVar18;
  undefined8 *puVar19;
  byte *pbVar20;
  undefined1 (*pauVar21) [16];
  longlong lVar22;
  short *psVar23;
  ulonglong uVar24;
  longlong lVar25;
  longlong lVar26;
  ulonglong uVar27;
  longlong lVar28;
  longlong lVar29;
  int iVar30;
  byte bVar31;
  undefined1 *puVar32;
  longlong local_e8;
  undefined8 *local_e0;
  ulonglong local_d8;
  longlong local_d0;
  ulonglong local_c8;
  undefined8 *local_c0;
  undefined8 *local_b8;
  longlong local_b0;
  int *local_a8;
  char *local_a0;
  char *local_98;
  longlong *local_90;
  longlong local_88;
  longlong local_80;
  uint local_74;
  longlong *local_70;
  longlong local_68;
  char local_59;
  
  local_68 = *param_1;
  uVar10 = (ulonglong)(param_4 != 0);
  local_74 = (uint)*(byte *)((longlong)param_3 + uVar10 + 0x2d);
  if ((local_74 == 7) && ((*(byte *)(local_68 + 0x32) & 8) != 0)) {
    return (undefined1 (*) [16])0x0;
  }
  if ((undefined1 (*) [16])param_3[uVar10 + 6] != (undefined1 (*) [16])0x0 || local_74 == 0) {
    return (undefined1 (*) [16])param_3[uVar10 + 6];
  }
  local_e8 = 0;
  local_e0 = (undefined8 *)0x0;
  local_70 = param_1;
  uVar11 = FUN_1400b4340(param_1,param_2,(longlong)param_3,&local_e8,&local_e0);
  if ((int)uVar11 != 0) {
    return (undefined1 (*) [16])0x0;
  }
  local_90 = param_3;
  local_80 = param_2;
  if ((int)param_3[5] < 1) {
    local_a0 = (char *)0x0;
    piVar16 = (int *)0x0;
    local_98 = (char *)0x0;
  }
  else {
    plVar1 = param_3 + 8;
    psVar2 = (short *)(param_2 + 0x34);
    local_59 = (local_74 != 10 || param_4 != 0) && local_74 != 7;
    local_98 = (char *)0x0;
    lVar29 = 0;
    lVar25 = 0;
    lVar22 = 0;
    piVar16 = (int *)0x0;
    local_a0 = (char *)0x0;
    lVar28 = local_68;
    do {
      plVar12 = (longlong *)((longlong)local_e0 + lVar25);
      if (local_e0 == (undefined8 *)0x0) {
        plVar12 = plVar1;
      }
      psVar23 = psVar2;
      if (local_e8 != 0) {
        psVar23 = (short *)(*(longlong *)(local_e8 + 8) + lVar29);
      }
      lVar26 = (longlong)(int)*plVar12;
      puVar17 = *(undefined8 **)(*(longlong *)(param_2 + 8) + (longlong)*psVar23 * 0x18);
      local_d8 = 0;
      uVar8 = 0;
      local_d0 = lVar25;
      local_b0 = lVar22;
      local_88 = lVar29;
      if (puVar17 != (undefined8 *)0x0) {
        uVar8 = FUN_1400d1d60((longlong)puVar17);
        uVar8 = uVar8 & 0x3fffffff;
      }
      puVar18 = *(undefined8 **)(*(longlong *)(*param_3 + 8) + lVar26 * 0x18);
      local_b8 = puVar17;
      local_a8 = piVar16;
      if (puVar18 != (undefined8 *)0x0) {
        uVar9 = FUN_1400d1d60((longlong)puVar18);
        local_d8 = (ulonglong)(uVar9 & 0x3fffffff);
      }
      local_c0 = puVar18;
      pcVar13 = (char *)FUN_14001cfd0(lVar28,0x4c);
      if (pcVar13 != (char *)0x0) {
        pcVar13[0] = '\0';
        pcVar13[1] = '\0';
        pcVar13[2] = '\0';
        pcVar13[3] = '\0';
        pcVar13[4] = '\0';
        pcVar13[5] = '\0';
        pcVar13[6] = '\0';
        pcVar13[7] = '\0';
        pcVar13[8] = '\0';
        pcVar13[9] = '\0';
        pcVar13[10] = '\0';
        pcVar13[0xb] = '\0';
        pcVar13[0xc] = '\0';
        pcVar13[0xd] = '\0';
        pcVar13[0xe] = '\0';
        pcVar13[0xf] = '\0';
        pcVar13[0x30] = '\0';
        pcVar13[0x31] = '\0';
        pcVar13[0x32] = '\0';
        pcVar13[0x33] = '\0';
        pcVar13[0x34] = '\0';
        pcVar13[0x35] = '\0';
        pcVar13[0x36] = '\0';
        pcVar13[0x37] = '\0';
        pcVar13[0x38] = '\0';
        pcVar13[0x39] = '\0';
        pcVar13[0x3a] = '\0';
        pcVar13[0x3b] = '\0';
        pcVar13[0x3c] = '\0';
        pcVar13[0x3d] = '\0';
        pcVar13[0x3e] = '\0';
        pcVar13[0x3f] = '\0';
        pcVar13[0x20] = '\0';
        pcVar13[0x21] = '\0';
        pcVar13[0x22] = '\0';
        pcVar13[0x23] = '\0';
        pcVar13[0x24] = '\0';
        pcVar13[0x25] = '\0';
        pcVar13[0x26] = '\0';
        pcVar13[0x27] = '\0';
        pcVar13[0x28] = '\0';
        pcVar13[0x29] = '\0';
        pcVar13[0x2a] = '\0';
        pcVar13[0x2b] = '\0';
        pcVar13[0x2c] = '\0';
        pcVar13[0x2d] = '\0';
        pcVar13[0x2e] = '\0';
        pcVar13[0x2f] = '\0';
        pcVar13[0x10] = '\0';
        pcVar13[0x11] = '\0';
        pcVar13[0x12] = '\0';
        pcVar13[0x13] = '\0';
        pcVar13[0x14] = '\0';
        pcVar13[0x15] = '\0';
        pcVar13[0x16] = '\0';
        pcVar13[0x17] = '\0';
        pcVar13[0x18] = '\0';
        pcVar13[0x19] = '\0';
        pcVar13[0x1a] = '\0';
        pcVar13[0x1b] = '\0';
        pcVar13[0x1c] = '\0';
        pcVar13[0x1d] = '\0';
        pcVar13[0x1e] = '\0';
        pcVar13[0x1f] = '\0';
        pcVar13[0x40] = '\0';
        pcVar13[0x41] = '\0';
        pcVar13[0x42] = '\0';
        pcVar13[0x43] = '\0';
        pcVar13[0x44] = '\0';
        pcVar13[0x45] = '\0';
        pcVar13[0x46] = '\0';
        pcVar13[0x47] = '\0';
        *pcVar13 = ';';
        pcVar13[0x32] = -1;
        pcVar13[0x33] = -1;
        *(char **)(pcVar13 + 8) = pcVar13 + 0x48;
        pcVar13[0x48] = 'o';
        pcVar13[0x49] = 'l';
        pcVar13[0x4a] = 'd';
        pcVar13[0x4b] = '\0';
        pcVar13[0x28] = '\x01';
        pcVar13[0x29] = '\0';
        pcVar13[0x2a] = '\0';
        pcVar13[0x2b] = '\0';
      }
      local_c8 = (ulonglong)(uVar8 + 0x49);
      pcVar14 = (char *)FUN_14001cfd0(lVar28,local_c8);
      uVar27 = local_d8;
      if (pcVar14 != (char *)0x0) {
        pcVar14[0] = '\0';
        pcVar14[1] = '\0';
        pcVar14[2] = '\0';
        pcVar14[3] = '\0';
        pcVar14[4] = '\0';
        pcVar14[5] = '\0';
        pcVar14[6] = '\0';
        pcVar14[7] = '\0';
        pcVar14[8] = '\0';
        pcVar14[9] = '\0';
        pcVar14[10] = '\0';
        pcVar14[0xb] = '\0';
        pcVar14[0xc] = '\0';
        pcVar14[0xd] = '\0';
        pcVar14[0xe] = '\0';
        pcVar14[0xf] = '\0';
        pcVar14[0x30] = '\0';
        pcVar14[0x31] = '\0';
        pcVar14[0x32] = '\0';
        pcVar14[0x33] = '\0';
        pcVar14[0x34] = '\0';
        pcVar14[0x35] = '\0';
        pcVar14[0x36] = '\0';
        pcVar14[0x37] = '\0';
        pcVar14[0x38] = '\0';
        pcVar14[0x39] = '\0';
        pcVar14[0x3a] = '\0';
        pcVar14[0x3b] = '\0';
        pcVar14[0x3c] = '\0';
        pcVar14[0x3d] = '\0';
        pcVar14[0x3e] = '\0';
        pcVar14[0x3f] = '\0';
        pcVar14[0x20] = '\0';
        pcVar14[0x21] = '\0';
        pcVar14[0x22] = '\0';
        pcVar14[0x23] = '\0';
        pcVar14[0x24] = '\0';
        pcVar14[0x25] = '\0';
        pcVar14[0x26] = '\0';
        pcVar14[0x27] = '\0';
        pcVar14[0x28] = '\0';
        pcVar14[0x29] = '\0';
        pcVar14[0x2a] = '\0';
        pcVar14[0x2b] = '\0';
        pcVar14[0x2c] = '\0';
        pcVar14[0x2d] = '\0';
        pcVar14[0x2e] = '\0';
        pcVar14[0x2f] = '\0';
        pcVar14[0x10] = '\0';
        pcVar14[0x11] = '\0';
        pcVar14[0x12] = '\0';
        pcVar14[0x13] = '\0';
        pcVar14[0x14] = '\0';
        pcVar14[0x15] = '\0';
        pcVar14[0x16] = '\0';
        pcVar14[0x17] = '\0';
        pcVar14[0x18] = '\0';
        pcVar14[0x19] = '\0';
        pcVar14[0x1a] = '\0';
        pcVar14[0x1b] = '\0';
        pcVar14[0x1c] = '\0';
        pcVar14[0x1d] = '\0';
        pcVar14[0x1e] = '\0';
        pcVar14[0x1f] = '\0';
        pcVar14[0x40] = '\0';
        pcVar14[0x41] = '\0';
        pcVar14[0x42] = '\0';
        pcVar14[0x43] = '\0';
        pcVar14[0x44] = '\0';
        pcVar14[0x45] = '\0';
        pcVar14[0x46] = '\0';
        pcVar14[0x47] = '\0';
        *pcVar14 = ';';
        pcVar14[0x32] = -1;
        pcVar14[0x33] = -1;
        *(char **)(pcVar14 + 8) = pcVar14 + 0x48;
        if (uVar8 == 0) {
          uVar24 = 0;
        }
        else {
          uVar24 = (ulonglong)uVar8;
          FUN_1400d2d90((undefined8 *)(pcVar14 + 0x48),local_b8,uVar24);
        }
        pcVar14[uVar24 + 0x48] = '\0';
        pcVar14[0x28] = '\x01';
        pcVar14[0x29] = '\0';
        pcVar14[0x2a] = '\0';
        pcVar14[0x2b] = '\0';
      }
      pcVar13 = (char *)FUN_14005c270(local_70,0x8c,pcVar13,pcVar14);
      iVar30 = (int)uVar27;
      pcVar14 = (char *)FUN_14001cfd0(lVar28,(ulonglong)(iVar30 + 0x49));
      if (pcVar14 != (char *)0x0) {
        pcVar14[0] = '\0';
        pcVar14[1] = '\0';
        pcVar14[2] = '\0';
        pcVar14[3] = '\0';
        pcVar14[4] = '\0';
        pcVar14[5] = '\0';
        pcVar14[6] = '\0';
        pcVar14[7] = '\0';
        pcVar14[8] = '\0';
        pcVar14[9] = '\0';
        pcVar14[10] = '\0';
        pcVar14[0xb] = '\0';
        pcVar14[0xc] = '\0';
        pcVar14[0xd] = '\0';
        pcVar14[0xe] = '\0';
        pcVar14[0xf] = '\0';
        pcVar14[0x30] = '\0';
        pcVar14[0x31] = '\0';
        pcVar14[0x32] = '\0';
        pcVar14[0x33] = '\0';
        pcVar14[0x34] = '\0';
        pcVar14[0x35] = '\0';
        pcVar14[0x36] = '\0';
        pcVar14[0x37] = '\0';
        pcVar14[0x38] = '\0';
        pcVar14[0x39] = '\0';
        pcVar14[0x3a] = '\0';
        pcVar14[0x3b] = '\0';
        pcVar14[0x3c] = '\0';
        pcVar14[0x3d] = '\0';
        pcVar14[0x3e] = '\0';
        pcVar14[0x3f] = '\0';
        pcVar14[0x20] = '\0';
        pcVar14[0x21] = '\0';
        pcVar14[0x22] = '\0';
        pcVar14[0x23] = '\0';
        pcVar14[0x24] = '\0';
        pcVar14[0x25] = '\0';
        pcVar14[0x26] = '\0';
        pcVar14[0x27] = '\0';
        pcVar14[0x28] = '\0';
        pcVar14[0x29] = '\0';
        pcVar14[0x2a] = '\0';
        pcVar14[0x2b] = '\0';
        pcVar14[0x2c] = '\0';
        pcVar14[0x2d] = '\0';
        pcVar14[0x2e] = '\0';
        pcVar14[0x2f] = '\0';
        pcVar14[0x10] = '\0';
        pcVar14[0x11] = '\0';
        pcVar14[0x12] = '\0';
        pcVar14[0x13] = '\0';
        pcVar14[0x14] = '\0';
        pcVar14[0x15] = '\0';
        pcVar14[0x16] = '\0';
        pcVar14[0x17] = '\0';
        pcVar14[0x18] = '\0';
        pcVar14[0x19] = '\0';
        pcVar14[0x1a] = '\0';
        pcVar14[0x1b] = '\0';
        pcVar14[0x1c] = '\0';
        pcVar14[0x1d] = '\0';
        pcVar14[0x1e] = '\0';
        pcVar14[0x1f] = '\0';
        pcVar14[0x40] = '\0';
        pcVar14[0x41] = '\0';
        pcVar14[0x42] = '\0';
        pcVar14[0x43] = '\0';
        pcVar14[0x44] = '\0';
        pcVar14[0x45] = '\0';
        pcVar14[0x46] = '\0';
        pcVar14[0x47] = '\0';
        *pcVar14 = ';';
        pcVar14[0x32] = -1;
        pcVar14[0x33] = -1;
        *(char **)(pcVar14 + 8) = pcVar14 + 0x48;
        if (iVar30 == 0) {
          uVar27 = 0;
        }
        else {
          uVar27 = uVar27 & 0xffffffff;
          FUN_1400d2d90((undefined8 *)(pcVar14 + 0x48),local_c0,uVar27);
        }
        pcVar14[uVar27 + 0x48] = '\0';
        pcVar14[0x28] = '\x01';
        pcVar14[0x29] = '\0';
        pcVar14[0x2a] = '\0';
        pcVar14[0x2b] = '\0';
      }
      plVar12 = local_70;
      pcVar13 = (char *)FUN_14005c270(local_70,0x35,pcVar13,pcVar14);
      local_a0 = FUN_140068ef0(plVar12,local_a0,pcVar13);
      if (param_4 != 0) {
        pcVar13 = (char *)FUN_14001cfd0(lVar28,0x4c);
        if (pcVar13 != (char *)0x0) {
          pcVar13[0] = '\0';
          pcVar13[1] = '\0';
          pcVar13[2] = '\0';
          pcVar13[3] = '\0';
          pcVar13[4] = '\0';
          pcVar13[5] = '\0';
          pcVar13[6] = '\0';
          pcVar13[7] = '\0';
          pcVar13[8] = '\0';
          pcVar13[9] = '\0';
          pcVar13[10] = '\0';
          pcVar13[0xb] = '\0';
          pcVar13[0xc] = '\0';
          pcVar13[0xd] = '\0';
          pcVar13[0xe] = '\0';
          pcVar13[0xf] = '\0';
          pcVar13[0x30] = '\0';
          pcVar13[0x31] = '\0';
          pcVar13[0x32] = '\0';
          pcVar13[0x33] = '\0';
          pcVar13[0x34] = '\0';
          pcVar13[0x35] = '\0';
          pcVar13[0x36] = '\0';
          pcVar13[0x37] = '\0';
          pcVar13[0x38] = '\0';
          pcVar13[0x39] = '\0';
          pcVar13[0x3a] = '\0';
          pcVar13[0x3b] = '\0';
          pcVar13[0x3c] = '\0';
          pcVar13[0x3d] = '\0';
          pcVar13[0x3e] = '\0';
          pcVar13[0x3f] = '\0';
          pcVar13[0x20] = '\0';
          pcVar13[0x21] = '\0';
          pcVar13[0x22] = '\0';
          pcVar13[0x23] = '\0';
          pcVar13[0x24] = '\0';
          pcVar13[0x25] = '\0';
          pcVar13[0x26] = '\0';
          pcVar13[0x27] = '\0';
          pcVar13[0x28] = '\0';
          pcVar13[0x29] = '\0';
          pcVar13[0x2a] = '\0';
          pcVar13[0x2b] = '\0';
          pcVar13[0x2c] = '\0';
          pcVar13[0x2d] = '\0';
          pcVar13[0x2e] = '\0';
          pcVar13[0x2f] = '\0';
          pcVar13[0x10] = '\0';
          pcVar13[0x11] = '\0';
          pcVar13[0x12] = '\0';
          pcVar13[0x13] = '\0';
          pcVar13[0x14] = '\0';
          pcVar13[0x15] = '\0';
          pcVar13[0x16] = '\0';
          pcVar13[0x17] = '\0';
          pcVar13[0x18] = '\0';
          pcVar13[0x19] = '\0';
          pcVar13[0x1a] = '\0';
          pcVar13[0x1b] = '\0';
          pcVar13[0x1c] = '\0';
          pcVar13[0x1d] = '\0';
          pcVar13[0x1e] = '\0';
          pcVar13[0x1f] = '\0';
          pcVar13[0x40] = '\0';
          pcVar13[0x41] = '\0';
          pcVar13[0x42] = '\0';
          pcVar13[0x43] = '\0';
          pcVar13[0x44] = '\0';
          pcVar13[0x45] = '\0';
          pcVar13[0x46] = '\0';
          pcVar13[0x47] = '\0';
          *pcVar13 = ';';
          pcVar13[0x32] = -1;
          pcVar13[0x33] = -1;
          *(char **)(pcVar13 + 8) = pcVar13 + 0x48;
          pcVar13[0x48] = 'o';
          pcVar13[0x49] = 'l';
          pcVar13[0x4a] = 'd';
          pcVar13[0x4b] = '\0';
          pcVar13[0x28] = '\x01';
          pcVar13[0x29] = '\0';
          pcVar13[0x2a] = '\0';
          pcVar13[0x2b] = '\0';
        }
        pcVar14 = (char *)FUN_14001cfd0(lVar28,local_c8);
        if (pcVar14 != (char *)0x0) {
          pcVar14[0] = '\0';
          pcVar14[1] = '\0';
          pcVar14[2] = '\0';
          pcVar14[3] = '\0';
          pcVar14[4] = '\0';
          pcVar14[5] = '\0';
          pcVar14[6] = '\0';
          pcVar14[7] = '\0';
          pcVar14[8] = '\0';
          pcVar14[9] = '\0';
          pcVar14[10] = '\0';
          pcVar14[0xb] = '\0';
          pcVar14[0xc] = '\0';
          pcVar14[0xd] = '\0';
          pcVar14[0xe] = '\0';
          pcVar14[0xf] = '\0';
          pcVar14[0x30] = '\0';
          pcVar14[0x31] = '\0';
          pcVar14[0x32] = '\0';
          pcVar14[0x33] = '\0';
          pcVar14[0x34] = '\0';
          pcVar14[0x35] = '\0';
          pcVar14[0x36] = '\0';
          pcVar14[0x37] = '\0';
          pcVar14[0x38] = '\0';
          pcVar14[0x39] = '\0';
          pcVar14[0x3a] = '\0';
          pcVar14[0x3b] = '\0';
          pcVar14[0x3c] = '\0';
          pcVar14[0x3d] = '\0';
          pcVar14[0x3e] = '\0';
          pcVar14[0x3f] = '\0';
          pcVar14[0x20] = '\0';
          pcVar14[0x21] = '\0';
          pcVar14[0x22] = '\0';
          pcVar14[0x23] = '\0';
          pcVar14[0x24] = '\0';
          pcVar14[0x25] = '\0';
          pcVar14[0x26] = '\0';
          pcVar14[0x27] = '\0';
          pcVar14[0x28] = '\0';
          pcVar14[0x29] = '\0';
          pcVar14[0x2a] = '\0';
          pcVar14[0x2b] = '\0';
          pcVar14[0x2c] = '\0';
          pcVar14[0x2d] = '\0';
          pcVar14[0x2e] = '\0';
          pcVar14[0x2f] = '\0';
          pcVar14[0x10] = '\0';
          pcVar14[0x11] = '\0';
          pcVar14[0x12] = '\0';
          pcVar14[0x13] = '\0';
          pcVar14[0x14] = '\0';
          pcVar14[0x15] = '\0';
          pcVar14[0x16] = '\0';
          pcVar14[0x17] = '\0';
          pcVar14[0x18] = '\0';
          pcVar14[0x19] = '\0';
          pcVar14[0x1a] = '\0';
          pcVar14[0x1b] = '\0';
          pcVar14[0x1c] = '\0';
          pcVar14[0x1d] = '\0';
          pcVar14[0x1e] = '\0';
          pcVar14[0x1f] = '\0';
          pcVar14[0x40] = '\0';
          pcVar14[0x41] = '\0';
          pcVar14[0x42] = '\0';
          pcVar14[0x43] = '\0';
          pcVar14[0x44] = '\0';
          pcVar14[0x45] = '\0';
          pcVar14[0x46] = '\0';
          pcVar14[0x47] = '\0';
          *pcVar14 = ';';
          pcVar14[0x32] = -1;
          pcVar14[0x33] = -1;
          *(char **)(pcVar14 + 8) = pcVar14 + 0x48;
          if (uVar8 == 0) {
            uVar27 = 0;
          }
          else {
            uVar27 = (ulonglong)uVar8;
            FUN_1400d2d90((undefined8 *)(pcVar14 + 0x48),local_b8,uVar27);
          }
          pcVar14[uVar27 + 0x48] = '\0';
          pcVar14[0x28] = '\x01';
          pcVar14[0x29] = '\0';
          pcVar14[0x2a] = '\0';
          pcVar14[0x2b] = '\0';
        }
        pcVar13 = (char *)FUN_14005c270(local_70,0x8c,pcVar13,pcVar14);
        pcVar14 = (char *)FUN_14001cfd0(lVar28,0x4c);
        if (pcVar14 != (char *)0x0) {
          pcVar14[0] = '\0';
          pcVar14[1] = '\0';
          pcVar14[2] = '\0';
          pcVar14[3] = '\0';
          pcVar14[4] = '\0';
          pcVar14[5] = '\0';
          pcVar14[6] = '\0';
          pcVar14[7] = '\0';
          pcVar14[8] = '\0';
          pcVar14[9] = '\0';
          pcVar14[10] = '\0';
          pcVar14[0xb] = '\0';
          pcVar14[0xc] = '\0';
          pcVar14[0xd] = '\0';
          pcVar14[0xe] = '\0';
          pcVar14[0xf] = '\0';
          pcVar14[0x30] = '\0';
          pcVar14[0x31] = '\0';
          pcVar14[0x32] = '\0';
          pcVar14[0x33] = '\0';
          pcVar14[0x34] = '\0';
          pcVar14[0x35] = '\0';
          pcVar14[0x36] = '\0';
          pcVar14[0x37] = '\0';
          pcVar14[0x38] = '\0';
          pcVar14[0x39] = '\0';
          pcVar14[0x3a] = '\0';
          pcVar14[0x3b] = '\0';
          pcVar14[0x3c] = '\0';
          pcVar14[0x3d] = '\0';
          pcVar14[0x3e] = '\0';
          pcVar14[0x3f] = '\0';
          pcVar14[0x20] = '\0';
          pcVar14[0x21] = '\0';
          pcVar14[0x22] = '\0';
          pcVar14[0x23] = '\0';
          pcVar14[0x24] = '\0';
          pcVar14[0x25] = '\0';
          pcVar14[0x26] = '\0';
          pcVar14[0x27] = '\0';
          pcVar14[0x28] = '\0';
          pcVar14[0x29] = '\0';
          pcVar14[0x2a] = '\0';
          pcVar14[0x2b] = '\0';
          pcVar14[0x2c] = '\0';
          pcVar14[0x2d] = '\0';
          pcVar14[0x2e] = '\0';
          pcVar14[0x2f] = '\0';
          pcVar14[0x10] = '\0';
          pcVar14[0x11] = '\0';
          pcVar14[0x12] = '\0';
          pcVar14[0x13] = '\0';
          pcVar14[0x14] = '\0';
          pcVar14[0x15] = '\0';
          pcVar14[0x16] = '\0';
          pcVar14[0x17] = '\0';
          pcVar14[0x18] = '\0';
          pcVar14[0x19] = '\0';
          pcVar14[0x1a] = '\0';
          pcVar14[0x1b] = '\0';
          pcVar14[0x1c] = '\0';
          pcVar14[0x1d] = '\0';
          pcVar14[0x1e] = '\0';
          pcVar14[0x1f] = '\0';
          pcVar14[0x40] = '\0';
          pcVar14[0x41] = '\0';
          pcVar14[0x42] = '\0';
          pcVar14[0x43] = '\0';
          pcVar14[0x44] = '\0';
          pcVar14[0x45] = '\0';
          pcVar14[0x46] = '\0';
          pcVar14[0x47] = '\0';
          *pcVar14 = ';';
          pcVar14[0x32] = -1;
          pcVar14[0x33] = -1;
          *(char **)(pcVar14 + 8) = pcVar14 + 0x48;
          pcVar14[0x48] = 'n';
          pcVar14[0x49] = 'e';
          pcVar14[0x4a] = 'w';
          pcVar14[0x4b] = '\0';
          pcVar14[0x28] = '\x01';
          pcVar14[0x29] = '\0';
          pcVar14[0x2a] = '\0';
          pcVar14[0x2b] = '\0';
        }
        pcVar15 = (char *)FUN_14001cfd0(lVar28,local_c8);
        if (pcVar15 != (char *)0x0) {
          pcVar15[0] = '\0';
          pcVar15[1] = '\0';
          pcVar15[2] = '\0';
          pcVar15[3] = '\0';
          pcVar15[4] = '\0';
          pcVar15[5] = '\0';
          pcVar15[6] = '\0';
          pcVar15[7] = '\0';
          pcVar15[8] = '\0';
          pcVar15[9] = '\0';
          pcVar15[10] = '\0';
          pcVar15[0xb] = '\0';
          pcVar15[0xc] = '\0';
          pcVar15[0xd] = '\0';
          pcVar15[0xe] = '\0';
          pcVar15[0xf] = '\0';
          pcVar15[0x30] = '\0';
          pcVar15[0x31] = '\0';
          pcVar15[0x32] = '\0';
          pcVar15[0x33] = '\0';
          pcVar15[0x34] = '\0';
          pcVar15[0x35] = '\0';
          pcVar15[0x36] = '\0';
          pcVar15[0x37] = '\0';
          pcVar15[0x38] = '\0';
          pcVar15[0x39] = '\0';
          pcVar15[0x3a] = '\0';
          pcVar15[0x3b] = '\0';
          pcVar15[0x3c] = '\0';
          pcVar15[0x3d] = '\0';
          pcVar15[0x3e] = '\0';
          pcVar15[0x3f] = '\0';
          pcVar15[0x20] = '\0';
          pcVar15[0x21] = '\0';
          pcVar15[0x22] = '\0';
          pcVar15[0x23] = '\0';
          pcVar15[0x24] = '\0';
          pcVar15[0x25] = '\0';
          pcVar15[0x26] = '\0';
          pcVar15[0x27] = '\0';
          pcVar15[0x28] = '\0';
          pcVar15[0x29] = '\0';
          pcVar15[0x2a] = '\0';
          pcVar15[0x2b] = '\0';
          pcVar15[0x2c] = '\0';
          pcVar15[0x2d] = '\0';
          pcVar15[0x2e] = '\0';
          pcVar15[0x2f] = '\0';
          pcVar15[0x10] = '\0';
          pcVar15[0x11] = '\0';
          pcVar15[0x12] = '\0';
          pcVar15[0x13] = '\0';
          pcVar15[0x14] = '\0';
          pcVar15[0x15] = '\0';
          pcVar15[0x16] = '\0';
          pcVar15[0x17] = '\0';
          pcVar15[0x18] = '\0';
          pcVar15[0x19] = '\0';
          pcVar15[0x1a] = '\0';
          pcVar15[0x1b] = '\0';
          pcVar15[0x1c] = '\0';
          pcVar15[0x1d] = '\0';
          pcVar15[0x1e] = '\0';
          pcVar15[0x1f] = '\0';
          pcVar15[0x40] = '\0';
          pcVar15[0x41] = '\0';
          pcVar15[0x42] = '\0';
          pcVar15[0x43] = '\0';
          pcVar15[0x44] = '\0';
          pcVar15[0x45] = '\0';
          pcVar15[0x46] = '\0';
          pcVar15[0x47] = '\0';
          *pcVar15 = ';';
          pcVar15[0x32] = -1;
          pcVar15[0x33] = -1;
          *(char **)(pcVar15 + 8) = pcVar15 + 0x48;
          if (uVar8 == 0) {
            uVar27 = 0;
          }
          else {
            uVar27 = (ulonglong)uVar8;
            FUN_1400d2d90((undefined8 *)(pcVar15 + 0x48),local_b8,uVar27);
          }
          pcVar15[uVar27 + 0x48] = '\0';
          pcVar15[0x28] = '\x01';
          pcVar15[0x29] = '\0';
          pcVar15[0x2a] = '\0';
          pcVar15[0x2b] = '\0';
          lVar28 = local_68;
        }
        plVar12 = local_70;
        pcVar14 = (char *)FUN_14005c270(local_70,0x8c,pcVar14,pcVar15);
        pcVar13 = (char *)FUN_14005c270(plVar12,0x2d,pcVar13,pcVar14);
        local_98 = FUN_140068ef0(plVar12,local_98,pcVar13);
      }
      param_3 = local_90;
      piVar16 = local_a8;
      lVar25 = local_d0;
      if (local_59 == '\0') {
        lVar29 = local_88;
        param_2 = local_80;
      }
      else {
        if (local_74 == 9) {
          lVar29 = *local_90;
          if ((((((*(byte *)(*(longlong *)(lVar29 + 8) + 0x12 + lVar26 * 0x18) & 0x60) == 0) &&
                (uVar4 = *(ushort *)(*(longlong *)(lVar29 + 8) + lVar26 * 0x18 + 0x10), uVar4 != 0))
               && (*(char *)(lVar29 + 0x3f) == '\0')) &&
              ((piVar3 = *(int **)(lVar29 + 0x50), piVar3 != (int *)0x0 &&
               ((int)(uint)uVar4 <= *piVar3)))) &&
             (*(char **)(piVar3 + (ulonglong)uVar4 * 8 + -6) != (char *)0x0)) {
            pcVar13 = FUN_14007fd20(lVar28,*(char **)(piVar3 + (ulonglong)uVar4 * 8 + -6),0,
                                    (undefined8 *)0x0);
            param_2 = local_80;
          }
          else {
            pcVar13 = (char *)FUN_14001cfd0(lVar28,0x48);
            param_2 = local_80;
            if (pcVar13 != (char *)0x0) {
              pcVar13[0] = '\0';
              pcVar13[1] = '\0';
              pcVar13[2] = '\0';
              pcVar13[3] = '\0';
              pcVar13[4] = '\0';
              pcVar13[5] = '\0';
              pcVar13[6] = '\0';
              pcVar13[7] = '\0';
              pcVar13[8] = '\0';
              pcVar13[9] = '\0';
              pcVar13[10] = '\0';
              pcVar13[0xb] = '\0';
              pcVar13[0xc] = '\0';
              pcVar13[0xd] = '\0';
              pcVar13[0xe] = '\0';
              pcVar13[0xf] = '\0';
              pcVar13[0x30] = '\0';
              pcVar13[0x31] = '\0';
              pcVar13[0x32] = '\0';
              pcVar13[0x33] = '\0';
              pcVar13[0x34] = '\0';
              pcVar13[0x35] = '\0';
              pcVar13[0x36] = '\0';
              pcVar13[0x37] = '\0';
              pcVar13[0x38] = '\0';
              pcVar13[0x39] = '\0';
              pcVar13[0x3a] = '\0';
              pcVar13[0x3b] = '\0';
              pcVar13[0x3c] = '\0';
              pcVar13[0x3d] = '\0';
              pcVar13[0x3e] = '\0';
              pcVar13[0x3f] = '\0';
              pcVar13[0x20] = '\0';
              pcVar13[0x21] = '\0';
              pcVar13[0x22] = '\0';
              pcVar13[0x23] = '\0';
              pcVar13[0x24] = '\0';
              pcVar13[0x25] = '\0';
              pcVar13[0x26] = '\0';
              pcVar13[0x27] = '\0';
              pcVar13[0x28] = '\0';
              pcVar13[0x29] = '\0';
              pcVar13[0x2a] = '\0';
              pcVar13[0x2b] = '\0';
              pcVar13[0x2c] = '\0';
              pcVar13[0x2d] = '\0';
              pcVar13[0x2e] = '\0';
              pcVar13[0x2f] = '\0';
              pcVar13[0x10] = '\0';
              pcVar13[0x11] = '\0';
              pcVar13[0x12] = '\0';
              pcVar13[0x13] = '\0';
              pcVar13[0x14] = '\0';
              pcVar13[0x15] = '\0';
              pcVar13[0x16] = '\0';
              pcVar13[0x17] = '\0';
              pcVar13[0x18] = '\0';
              pcVar13[0x19] = '\0';
              pcVar13[0x1a] = '\0';
              pcVar13[0x1b] = '\0';
              pcVar13[0x1c] = '\0';
              pcVar13[0x1d] = '\0';
              pcVar13[0x1e] = '\0';
              pcVar13[0x1f] = '\0';
              pcVar13[0x40] = '\0';
              pcVar13[0x41] = '\0';
              pcVar13[0x42] = '\0';
              pcVar13[0x43] = '\0';
              pcVar13[0x44] = '\0';
              pcVar13[0x45] = '\0';
              pcVar13[0x46] = '\0';
              pcVar13[0x47] = '\0';
              *pcVar13 = 'x';
              pcVar13[0x32] = -1;
              pcVar13[0x33] = -1;
              pcVar13[0x28] = '\x01';
              pcVar13[0x29] = '\0';
              pcVar13[0x2a] = '\0';
              pcVar13[0x2b] = '\0';
              goto joined_r0x0001400b7c65;
            }
            pcVar13 = (char *)0x0;
          }
joined_r0x0001400b7d0c:
          local_80 = param_2;
          if (piVar16 == (int *)0x0) goto LAB_1400b7d8d;
LAB_1400b7d0e:
          lVar29 = local_88;
          iVar30 = *piVar16;
          lVar22 = (longlong)iVar30;
          if (piVar16[1] <= iVar30) {
            piVar16 = FUN_1400b0150(*local_70,piVar16,pcVar13);
            goto LAB_1400b7d9c;
          }
          *piVar16 = iVar30 + 1;
          piVar3 = piVar16 + lVar22 * 8 + 4;
          piVar3[0] = 0;
          piVar3[1] = 0;
          piVar3[2] = 0;
          piVar3[3] = 0;
          (piVar16 + lVar22 * 8 + 8)[0] = 0;
          (piVar16 + lVar22 * 8 + 8)[1] = 0;
          *(char **)(piVar16 + lVar22 * 8 + 2) = pcVar13;
        }
        else {
          if (local_74 != 10) {
            pcVar13 = (char *)FUN_14001cfd0(lVar28,0x48);
            param_3 = local_90;
            param_2 = local_80;
            if (pcVar13 == (char *)0x0) {
              pcVar13 = (char *)0x0;
            }
            else {
              pcVar13[0] = '\0';
              pcVar13[1] = '\0';
              pcVar13[2] = '\0';
              pcVar13[3] = '\0';
              pcVar13[4] = '\0';
              pcVar13[5] = '\0';
              pcVar13[6] = '\0';
              pcVar13[7] = '\0';
              pcVar13[8] = '\0';
              pcVar13[9] = '\0';
              pcVar13[10] = '\0';
              pcVar13[0xb] = '\0';
              pcVar13[0xc] = '\0';
              pcVar13[0xd] = '\0';
              pcVar13[0xe] = '\0';
              pcVar13[0xf] = '\0';
              pcVar13[0x30] = '\0';
              pcVar13[0x31] = '\0';
              pcVar13[0x32] = '\0';
              pcVar13[0x33] = '\0';
              pcVar13[0x34] = '\0';
              pcVar13[0x35] = '\0';
              pcVar13[0x36] = '\0';
              pcVar13[0x37] = '\0';
              pcVar13[0x38] = '\0';
              pcVar13[0x39] = '\0';
              pcVar13[0x3a] = '\0';
              pcVar13[0x3b] = '\0';
              pcVar13[0x3c] = '\0';
              pcVar13[0x3d] = '\0';
              pcVar13[0x3e] = '\0';
              pcVar13[0x3f] = '\0';
              pcVar13[0x20] = '\0';
              pcVar13[0x21] = '\0';
              pcVar13[0x22] = '\0';
              pcVar13[0x23] = '\0';
              pcVar13[0x24] = '\0';
              pcVar13[0x25] = '\0';
              pcVar13[0x26] = '\0';
              pcVar13[0x27] = '\0';
              pcVar13[0x28] = '\0';
              pcVar13[0x29] = '\0';
              pcVar13[0x2a] = '\0';
              pcVar13[0x2b] = '\0';
              pcVar13[0x2c] = '\0';
              pcVar13[0x2d] = '\0';
              pcVar13[0x2e] = '\0';
              pcVar13[0x2f] = '\0';
              pcVar13[0x10] = '\0';
              pcVar13[0x11] = '\0';
              pcVar13[0x12] = '\0';
              pcVar13[0x13] = '\0';
              pcVar13[0x14] = '\0';
              pcVar13[0x15] = '\0';
              pcVar13[0x16] = '\0';
              pcVar13[0x17] = '\0';
              pcVar13[0x18] = '\0';
              pcVar13[0x19] = '\0';
              pcVar13[0x1a] = '\0';
              pcVar13[0x1b] = '\0';
              pcVar13[0x1c] = '\0';
              pcVar13[0x1d] = '\0';
              pcVar13[0x1e] = '\0';
              pcVar13[0x1f] = '\0';
              pcVar13[0x40] = '\0';
              pcVar13[0x41] = '\0';
              pcVar13[0x42] = '\0';
              pcVar13[0x43] = '\0';
              pcVar13[0x44] = '\0';
              pcVar13[0x45] = '\0';
              pcVar13[0x46] = '\0';
              pcVar13[0x47] = '\0';
              *pcVar13 = 'x';
              pcVar13[0x32] = -1;
              pcVar13[0x33] = -1;
              pcVar13[0x28] = '\x01';
              pcVar13[0x29] = '\0';
              pcVar13[0x2a] = '\0';
              pcVar13[0x2b] = '\0';
            }
            goto joined_r0x0001400b7d0c;
          }
          pcVar13 = (char *)FUN_14001cfd0(lVar28,0x4c);
          if (pcVar13 != (char *)0x0) {
            pcVar13[0] = '\0';
            pcVar13[1] = '\0';
            pcVar13[2] = '\0';
            pcVar13[3] = '\0';
            pcVar13[4] = '\0';
            pcVar13[5] = '\0';
            pcVar13[6] = '\0';
            pcVar13[7] = '\0';
            pcVar13[8] = '\0';
            pcVar13[9] = '\0';
            pcVar13[10] = '\0';
            pcVar13[0xb] = '\0';
            pcVar13[0xc] = '\0';
            pcVar13[0xd] = '\0';
            pcVar13[0xe] = '\0';
            pcVar13[0xf] = '\0';
            pcVar13[0x30] = '\0';
            pcVar13[0x31] = '\0';
            pcVar13[0x32] = '\0';
            pcVar13[0x33] = '\0';
            pcVar13[0x34] = '\0';
            pcVar13[0x35] = '\0';
            pcVar13[0x36] = '\0';
            pcVar13[0x37] = '\0';
            pcVar13[0x38] = '\0';
            pcVar13[0x39] = '\0';
            pcVar13[0x3a] = '\0';
            pcVar13[0x3b] = '\0';
            pcVar13[0x3c] = '\0';
            pcVar13[0x3d] = '\0';
            pcVar13[0x3e] = '\0';
            pcVar13[0x3f] = '\0';
            pcVar13[0x20] = '\0';
            pcVar13[0x21] = '\0';
            pcVar13[0x22] = '\0';
            pcVar13[0x23] = '\0';
            pcVar13[0x24] = '\0';
            pcVar13[0x25] = '\0';
            pcVar13[0x26] = '\0';
            pcVar13[0x27] = '\0';
            pcVar13[0x28] = '\0';
            pcVar13[0x29] = '\0';
            pcVar13[0x2a] = '\0';
            pcVar13[0x2b] = '\0';
            pcVar13[0x2c] = '\0';
            pcVar13[0x2d] = '\0';
            pcVar13[0x2e] = '\0';
            pcVar13[0x2f] = '\0';
            pcVar13[0x10] = '\0';
            pcVar13[0x11] = '\0';
            pcVar13[0x12] = '\0';
            pcVar13[0x13] = '\0';
            pcVar13[0x14] = '\0';
            pcVar13[0x15] = '\0';
            pcVar13[0x16] = '\0';
            pcVar13[0x17] = '\0';
            pcVar13[0x18] = '\0';
            pcVar13[0x19] = '\0';
            pcVar13[0x1a] = '\0';
            pcVar13[0x1b] = '\0';
            pcVar13[0x1c] = '\0';
            pcVar13[0x1d] = '\0';
            pcVar13[0x1e] = '\0';
            pcVar13[0x1f] = '\0';
            pcVar13[0x40] = '\0';
            pcVar13[0x41] = '\0';
            pcVar13[0x42] = '\0';
            pcVar13[0x43] = '\0';
            pcVar13[0x44] = '\0';
            pcVar13[0x45] = '\0';
            pcVar13[0x46] = '\0';
            pcVar13[0x47] = '\0';
            *pcVar13 = ';';
            pcVar13[0x32] = -1;
            pcVar13[0x33] = -1;
            *(char **)(pcVar13 + 8) = pcVar13 + 0x48;
            pcVar13[0x48] = 'n';
            pcVar13[0x49] = 'e';
            pcVar13[0x4a] = 'w';
            pcVar13[0x4b] = '\0';
            pcVar13[0x28] = '\x01';
            pcVar13[0x29] = '\0';
            pcVar13[0x2a] = '\0';
            pcVar13[0x2b] = '\0';
          }
          pcVar14 = (char *)FUN_14001cfd0(lVar28,local_c8);
          param_2 = local_80;
          param_3 = local_90;
          if (pcVar14 != (char *)0x0) {
            pcVar14[0] = '\0';
            pcVar14[1] = '\0';
            pcVar14[2] = '\0';
            pcVar14[3] = '\0';
            pcVar14[4] = '\0';
            pcVar14[5] = '\0';
            pcVar14[6] = '\0';
            pcVar14[7] = '\0';
            pcVar14[8] = '\0';
            pcVar14[9] = '\0';
            pcVar14[10] = '\0';
            pcVar14[0xb] = '\0';
            pcVar14[0xc] = '\0';
            pcVar14[0xd] = '\0';
            pcVar14[0xe] = '\0';
            pcVar14[0xf] = '\0';
            pcVar14[0x30] = '\0';
            pcVar14[0x31] = '\0';
            pcVar14[0x32] = '\0';
            pcVar14[0x33] = '\0';
            pcVar14[0x34] = '\0';
            pcVar14[0x35] = '\0';
            pcVar14[0x36] = '\0';
            pcVar14[0x37] = '\0';
            pcVar14[0x38] = '\0';
            pcVar14[0x39] = '\0';
            pcVar14[0x3a] = '\0';
            pcVar14[0x3b] = '\0';
            pcVar14[0x3c] = '\0';
            pcVar14[0x3d] = '\0';
            pcVar14[0x3e] = '\0';
            pcVar14[0x3f] = '\0';
            pcVar14[0x20] = '\0';
            pcVar14[0x21] = '\0';
            pcVar14[0x22] = '\0';
            pcVar14[0x23] = '\0';
            pcVar14[0x24] = '\0';
            pcVar14[0x25] = '\0';
            pcVar14[0x26] = '\0';
            pcVar14[0x27] = '\0';
            pcVar14[0x28] = '\0';
            pcVar14[0x29] = '\0';
            pcVar14[0x2a] = '\0';
            pcVar14[0x2b] = '\0';
            pcVar14[0x2c] = '\0';
            pcVar14[0x2d] = '\0';
            pcVar14[0x2e] = '\0';
            pcVar14[0x2f] = '\0';
            pcVar14[0x10] = '\0';
            pcVar14[0x11] = '\0';
            pcVar14[0x12] = '\0';
            pcVar14[0x13] = '\0';
            pcVar14[0x14] = '\0';
            pcVar14[0x15] = '\0';
            pcVar14[0x16] = '\0';
            pcVar14[0x17] = '\0';
            pcVar14[0x18] = '\0';
            pcVar14[0x19] = '\0';
            pcVar14[0x1a] = '\0';
            pcVar14[0x1b] = '\0';
            pcVar14[0x1c] = '\0';
            pcVar14[0x1d] = '\0';
            pcVar14[0x1e] = '\0';
            pcVar14[0x1f] = '\0';
            pcVar14[0x40] = '\0';
            pcVar14[0x41] = '\0';
            pcVar14[0x42] = '\0';
            pcVar14[0x43] = '\0';
            pcVar14[0x44] = '\0';
            pcVar14[0x45] = '\0';
            pcVar14[0x46] = '\0';
            pcVar14[0x47] = '\0';
            *pcVar14 = ';';
            pcVar14[0x32] = -1;
            pcVar14[0x33] = -1;
            *(char **)(pcVar14 + 8) = pcVar14 + 0x48;
            if (uVar8 == 0) {
              uVar27 = 0;
            }
            else {
              uVar27 = (ulonglong)uVar8;
              FUN_1400d2d90((undefined8 *)(pcVar14 + 0x48),local_b8,uVar27);
            }
            pcVar14[uVar27 + 0x48] = '\0';
            pcVar14[0x28] = '\x01';
            pcVar14[0x29] = '\0';
            pcVar14[0x2a] = '\0';
            pcVar14[0x2b] = '\0';
          }
          pcVar13 = (char *)FUN_14005c270(local_70,0x8c,pcVar13,pcVar14);
          lVar25 = local_d0;
          piVar16 = local_a8;
joined_r0x0001400b7c65:
          if (piVar16 != (int *)0x0) goto LAB_1400b7d0e;
LAB_1400b7d8d:
          lVar29 = local_88;
          piVar16 = (int *)FUN_1400b0080(*local_70,pcVar13);
LAB_1400b7d9c:
          if (piVar16 == (int *)0x0) {
            piVar16 = (int *)0x0;
            goto LAB_1400b770c;
          }
        }
        iVar30 = *piVar16;
        if (local_c0 == (undefined8 *)0x0) {
          puVar17 = (undefined8 *)0x0;
        }
        else {
          uVar27 = local_d8 & 0xffffffff;
          puVar17 = FUN_14001cfd0(*local_70,uVar27 + 1);
          if (puVar17 == (undefined8 *)0x0) {
            puVar17 = (undefined8 *)0x0;
          }
          else {
            FUN_1400d2d90(puVar17,local_c0,uVar27);
            *(undefined1 *)((longlong)puVar17 + uVar27) = 0;
          }
          lVar29 = local_88;
        }
        *(undefined8 **)(piVar16 + (longlong)iVar30 * 8 + -4) = puVar17;
        lVar25 = local_d0;
        lVar28 = local_68;
      }
LAB_1400b770c:
      lVar22 = local_b0 + 1;
      lVar25 = lVar25 + 4;
      lVar29 = lVar29 + 2;
    } while (lVar22 < (int)param_3[5]);
  }
  puVar17 = local_e0;
  if (local_e0 != (undefined8 *)0x0) {
    if (local_68 == 0) {
LAB_1400b7e6c:
      if (DAT_14011ca28 != 0) {
        iVar30 = (*DAT_14011ca60)(local_e0);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar30;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar17);
    }
    else if (*(longlong *)(local_68 + 0x300) == 0) {
      if (*(undefined8 **)(local_68 + 0x1f0) <= local_e0) goto LAB_1400b7e6c;
      if (local_e0 < *(undefined8 **)(local_68 + 0x1e0)) {
        if (local_e0 < *(undefined8 **)(local_68 + 0x1e8)) goto LAB_1400b7e6c;
        *local_e0 = *(undefined8 *)(local_68 + 0x1c8);
        *(undefined8 **)(local_68 + 0x1c8) = local_e0;
      }
      else {
        *local_e0 = *(undefined8 *)(local_68 + 0x1d8);
        *(undefined8 **)(local_68 + 0x1d8) = local_e0;
      }
    }
    else {
      FUN_14001cf80(local_68,(ulonglong)local_e0);
    }
  }
  puVar17 = *(undefined8 **)*param_3;
  if (puVar17 == (undefined8 *)0x0) {
    uVar27 = 0;
  }
  else {
    uVar8 = FUN_1400d1d60((longlong)puVar17);
    uVar27 = (ulonglong)(uVar8 & 0x3fffffff);
  }
  plVar1 = local_70;
  local_a8 = piVar16;
  if (local_74 != 7) {
    puVar18 = (undefined8 *)0x0;
    goto LAB_1400b8077;
  }
  pcVar13 = (char *)FUN_14001cfd0(local_68,0x66);
  if (pcVar13 != (char *)0x0) {
    pcVar13[0] = '\0';
    pcVar13[1] = '\0';
    pcVar13[2] = '\0';
    pcVar13[3] = '\0';
    pcVar13[4] = '\0';
    pcVar13[5] = '\0';
    pcVar13[6] = '\0';
    pcVar13[7] = '\0';
    pcVar13[8] = '\0';
    pcVar13[9] = '\0';
    pcVar13[10] = '\0';
    pcVar13[0xb] = '\0';
    pcVar13[0xc] = '\0';
    pcVar13[0xd] = '\0';
    pcVar13[0xe] = '\0';
    pcVar13[0xf] = '\0';
    pcVar13[0x30] = '\0';
    pcVar13[0x31] = '\0';
    pcVar13[0x32] = '\0';
    pcVar13[0x33] = '\0';
    pcVar13[0x34] = '\0';
    pcVar13[0x35] = '\0';
    pcVar13[0x36] = '\0';
    pcVar13[0x37] = '\0';
    pcVar13[0x38] = '\0';
    pcVar13[0x39] = '\0';
    pcVar13[0x3a] = '\0';
    pcVar13[0x3b] = '\0';
    pcVar13[0x3c] = '\0';
    pcVar13[0x3d] = '\0';
    pcVar13[0x3e] = '\0';
    pcVar13[0x3f] = '\0';
    pcVar13[0x20] = '\0';
    pcVar13[0x21] = '\0';
    pcVar13[0x22] = '\0';
    pcVar13[0x23] = '\0';
    pcVar13[0x24] = '\0';
    pcVar13[0x25] = '\0';
    pcVar13[0x26] = '\0';
    pcVar13[0x27] = '\0';
    pcVar13[0x28] = '\0';
    pcVar13[0x29] = '\0';
    pcVar13[0x2a] = '\0';
    pcVar13[0x2b] = '\0';
    pcVar13[0x2c] = '\0';
    pcVar13[0x2d] = '\0';
    pcVar13[0x2e] = '\0';
    pcVar13[0x2f] = '\0';
    pcVar13[0x10] = '\0';
    pcVar13[0x11] = '\0';
    pcVar13[0x12] = '\0';
    pcVar13[0x13] = '\0';
    pcVar13[0x14] = '\0';
    pcVar13[0x15] = '\0';
    pcVar13[0x16] = '\0';
    pcVar13[0x17] = '\0';
    pcVar13[0x18] = '\0';
    pcVar13[0x19] = '\0';
    pcVar13[0x1a] = '\0';
    pcVar13[0x1b] = '\0';
    pcVar13[0x1c] = '\0';
    pcVar13[0x1d] = '\0';
    pcVar13[0x1e] = '\0';
    pcVar13[0x1f] = '\0';
    pcVar13[0x40] = '\0';
    pcVar13[0x41] = '\0';
    pcVar13[0x42] = '\0';
    pcVar13[0x43] = '\0';
    pcVar13[0x44] = '\0';
    pcVar13[0x45] = '\0';
    pcVar13[0x46] = '\0';
    pcVar13[0x47] = '\0';
    pcVar13[0] = 'G';
    pcVar13[1] = '\x02';
    pcVar13[0x32] = -1;
    pcVar13[0x33] = -1;
    *(char **)(pcVar13 + 8) = pcVar13 + 0x48;
    pcVar13[0x48] = 'F';
    pcVar13[0x49] = 'O';
    pcVar13[0x4a] = 'R';
    pcVar13[0x4b] = 'E';
    pcVar13[0x4c] = 'I';
    pcVar13[0x4d] = 'G';
    pcVar13[0x4e] = 'N';
    pcVar13[0x4f] = ' ';
    pcVar13[0x50] = 'K';
    pcVar13[0x51] = 'E';
    pcVar13[0x52] = 'Y';
    pcVar13[0x53] = ' ';
    pcVar13[0x54] = 'c';
    pcVar13[0x55] = 'o';
    pcVar13[0x56] = 'n';
    pcVar13[0x57] = 's';
    pcVar13[0x55] = 'o';
    pcVar13[0x56] = 'n';
    pcVar13[0x57] = 's';
    pcVar13[0x58] = 't';
    pcVar13[0x59] = 'r';
    pcVar13[0x5a] = 'a';
    pcVar13[0x5b] = 'i';
    pcVar13[0x5c] = 'n';
    pcVar13[0x5d] = 't';
    pcVar13[0x5e] = ' ';
    pcVar13[0x5f] = 'f';
    pcVar13[0x60] = 'a';
    pcVar13[0x61] = 'i';
    pcVar13[0x62] = 'l';
    pcVar13[99] = 'e';
    pcVar13[100] = 'd';
    pcVar13[0x65] = '\0';
    pcVar13[0x28] = '\x01';
    pcVar13[0x29] = '\0';
    pcVar13[0x2a] = '\0';
    pcVar13[0x2b] = '\0';
  }
  puVar18 = FUN_1400b0080(*plVar1,pcVar13);
  lVar25 = *plVar1;
  puVar19 = FUN_14001cfd0(lVar25,0x78);
  if (puVar19 != (undefined8 *)0x0) {
    *puVar19 = 0x100000001;
    puVar19[9] = 0;
    puVar19[10] = 0;
    puVar19[1] = 0;
    puVar19[2] = 0;
    puVar19[3] = 0;
    puVar19[4] = 0;
    puVar19[5] = 0;
    puVar19[6] = 0;
    puVar19[7] = 0;
    puVar19[8] = 0;
    puVar19[0xb] = 0;
    puVar19[0xc] = 0;
    puVar19[0xd] = 0;
    puVar19[0xe] = 0;
    *(undefined4 *)((longlong)puVar19 + 0x4c) = 0xffffffff;
    if ((puVar17 == (undefined8 *)0x0) ||
       (pbVar20 = (byte *)FUN_14001cfd0(lVar25,uVar27 + 1), pbVar20 == (byte *)0x0)) {
      pbVar20 = (byte *)0x0;
    }
    else {
      FUN_1400d2d90((undefined8 *)pbVar20,puVar17,uVar27);
      pbVar20[uVar27] = 0;
      bVar31 = *pbVar20;
      if ((char)(&DAT_1400fd560)[bVar31] < '\0') {
        bVar5 = 0x5d;
        if (bVar31 != 0x5b) {
          bVar5 = bVar31;
        }
        iVar30 = 1;
        uVar24 = 0;
        do {
          bVar31 = pbVar20[iVar30];
          if (pbVar20[iVar30] == bVar5) {
            if (pbVar20[(longlong)iVar30 + 1] != bVar5) goto LAB_1400b82bf;
            iVar30 = iVar30 + 1;
            bVar31 = bVar5;
          }
          pbVar20[uVar24] = bVar31;
          uVar24 = uVar24 + 1;
          iVar30 = iVar30 + 1;
        } while( true );
      }
    }
    goto LAB_1400b8027;
  }
LAB_1400b8033:
  puVar18 = FUN_140061fe0(local_70,puVar18,puVar19,local_a0,0,0,0,0,0);
  local_a0 = (char *)0x0;
LAB_1400b8077:
  *(int *)(local_68 + 0x1a0) = *(int *)(local_68 + 0x1a0) + 1;
  *(undefined2 *)(local_68 + 0x1a4) = 0;
  pauVar21 = (undefined1 (*) [16])FUN_14001cfd0(local_68,uVar27 + 0xa9);
  if (pauVar21 == (undefined1 (*) [16])0x0) {
    puVar32 = (undefined1 *)0x0;
    pcVar13 = local_98;
    piVar16 = local_a8;
  }
  else {
    pcVar13 = (char *)0x0;
    FUN_1400d1de0(pauVar21,0,uVar27 + 0xa9);
    puVar32 = pauVar21[4] + 8;
    *(undefined1 **)(pauVar21[3] + 8) = puVar32;
    *(undefined1 **)pauVar21[6] = pauVar21[10] + 8;
    FUN_1400d2d90((undefined8 *)(pauVar21[10] + 8),puVar17,uVar27);
    lVar25 = local_68;
    if (local_a0 != (char *)0x0) {
      pcVar13 = FUN_14007fd20(local_68,local_a0,1,(undefined8 *)0x0);
    }
    piVar16 = local_a8;
    *(char **)pauVar21[7] = pcVar13;
    puVar17 = FUN_14007f0d0(lVar25,local_a8,1);
    *(undefined8 **)(pauVar21[7] + 8) = puVar17;
    uVar11 = FUN_14007ee00(lVar25,(undefined1 *)puVar18,1);
    plVar1 = local_70;
    *(undefined8 *)(pauVar21[5] + 8) = uVar11;
    if (local_98 == (char *)0x0) {
      pcVar13 = (char *)0x0;
    }
    else {
      pcVar13 = (char *)FUN_14001cfd0(*local_70,0x48);
      if (pcVar13 == (char *)0x0) {
        FUN_14004fd70(*plVar1,local_98);
        pcVar14 = (char *)0x0;
      }
      else {
        pcVar13[0] = '\0';
        pcVar13[1] = '\0';
        pcVar13[2] = '\0';
        pcVar13[3] = '\0';
        pcVar13[4] = '\0';
        pcVar13[5] = '\0';
        pcVar13[6] = '\0';
        pcVar13[7] = '\0';
        pcVar13[8] = '\0';
        pcVar13[9] = '\0';
        pcVar13[10] = '\0';
        pcVar13[0xb] = '\0';
        pcVar13[0xc] = '\0';
        pcVar13[0xd] = '\0';
        pcVar13[0xe] = '\0';
        pcVar13[0xf] = '\0';
        pcVar13[0x30] = '\0';
        pcVar13[0x31] = '\0';
        pcVar13[0x32] = '\0';
        pcVar13[0x33] = '\0';
        pcVar13[0x34] = '\0';
        pcVar13[0x35] = '\0';
        pcVar13[0x36] = '\0';
        pcVar13[0x37] = '\0';
        pcVar13[0x38] = '\0';
        pcVar13[0x39] = '\0';
        pcVar13[0x3a] = '\0';
        pcVar13[0x3b] = '\0';
        pcVar13[0x3c] = '\0';
        pcVar13[0x3d] = '\0';
        pcVar13[0x3e] = '\0';
        pcVar13[0x3f] = '\0';
        pcVar13[0x10] = '\0';
        pcVar13[0x11] = '\0';
        pcVar13[0x12] = '\0';
        pcVar13[0x13] = '\0';
        pcVar13[0x14] = '\0';
        pcVar13[0x15] = '\0';
        pcVar13[0x16] = '\0';
        pcVar13[0x17] = '\0';
        pcVar13[0x18] = '\0';
        pcVar13[0x19] = '\0';
        pcVar13[0x1a] = '\0';
        pcVar13[0x1b] = '\0';
        pcVar13[0x1c] = '\0';
        pcVar13[0x1d] = '\0';
        pcVar13[0x1e] = '\0';
        pcVar13[0x1f] = '\0';
        pcVar13[0x20] = '\0';
        pcVar13[0x21] = '\0';
        pcVar13[0x22] = '\0';
        pcVar13[0x23] = '\0';
        pcVar13[0x24] = '\0';
        pcVar13[0x25] = '\0';
        pcVar13[0x26] = '\0';
        pcVar13[0x27] = '\0';
        pcVar13[0x28] = '\0';
        pcVar13[0x29] = '\0';
        pcVar13[0x2a] = '\0';
        pcVar13[0x2b] = '\0';
        pcVar13[0x2c] = '\0';
        pcVar13[0x2d] = '\0';
        pcVar13[0x2e] = '\0';
        pcVar13[0x2f] = '\0';
        pcVar13[0x40] = '\0';
        pcVar13[0x41] = '\0';
        pcVar13[0x42] = '\0';
        pcVar13[0x43] = '\0';
        pcVar13[0x44] = '\0';
        pcVar13[0x45] = '\0';
        pcVar13[0x46] = '\0';
        pcVar13[0x47] = '\0';
        *pcVar13 = '\x13';
        pcVar13[0x32] = -1;
        pcVar13[0x33] = -1;
        *(char **)(pcVar13 + 0x10) = local_98;
        *(uint *)(pcVar13 + 4) = *(uint *)(local_98 + 4) & 0x200104;
        FUN_1400bf660((longlong)pcVar13);
        if (*(int *)(*plVar1 + 0x94) < *(int *)(pcVar13 + 0x28)) {
          FUN_1400117e0(plVar1);
        }
        pcVar14 = FUN_14007fd20(local_68,pcVar13,1,(undefined8 *)0x0);
      }
      *(char **)(pauVar21[1] + 8) = pcVar14;
    }
  }
  piVar3 = (int *)(local_68 + 0x1a0);
  *piVar3 = *piVar3 + -1;
  if (*piVar3 == 0) {
    uVar7 = *(undefined2 *)(local_68 + 0x1a6);
  }
  else {
    uVar7 = 0;
  }
  *(undefined2 *)(local_68 + 0x1a4) = uVar7;
  if (local_a0 != (char *)0x0) {
    FUN_14004fd70(local_68,local_a0);
  }
  if (pcVar13 != (char *)0x0) {
    FUN_14004fd70(local_68,pcVar13);
  }
  if (piVar16 != (int *)0x0) {
    FUN_140055d40(local_68,piVar16);
  }
  lVar25 = local_68;
  if (puVar18 != (undefined8 *)0x0) {
    FUN_140050200(local_68,puVar18,1);
  }
  if (*(char *)(lVar25 + 99) == '\x01') {
    FUN_1400557c0(lVar25,(undefined8 *)pauVar21);
    return (undefined1 (*) [16])0x0;
  }
  if (local_74 == 7) {
    uVar6 = 0x89;
  }
  else if ((local_74 == 10) && (param_4 == 0)) {
    uVar6 = 0x7f;
  }
  else {
    uVar6 = 0x80;
  }
  *puVar32 = uVar6;
  *(undefined1 (**) [16])(puVar32 + 8) = pauVar21;
  uVar11 = *(undefined8 *)(local_80 + 0x60);
  *(undefined8 *)(pauVar21[2] + 8) = uVar11;
  *(undefined8 *)pauVar21[3] = uVar11;
  local_90[uVar10 + 6] = (longlong)pauVar21;
  pauVar21[1][0] = -0x80 - (param_4 == 0);
  return pauVar21;
LAB_1400b82bf:
  pbVar20[uVar24 & 0xffffffff] = 0;
LAB_1400b8027:
  puVar19[3] = pbVar20;
  puVar19[2] = 0;
  goto LAB_1400b8033;
}

