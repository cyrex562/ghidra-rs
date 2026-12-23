
void FUN_1400b6ab0(undefined **param_1,uint *param_2,longlong param_3,longlong param_4,
                  longlong *param_5,undefined1 (*param_6) [16],int param_7,int param_8)

{
  undefined8 *puVar1;
  byte bVar2;
  longlong *plVar3;
  uint uVar4;
  uint *puVar5;
  undefined1 (*pauVar6) [16];
  undefined1 (*pauVar7) [16];
  char *pcVar8;
  char *pcVar9;
  longlong *plVar10;
  int iVar11;
  undefined1 *puVar12;
  longlong lVar13;
  ulonglong uVar14;
  ushort uVar15;
  longlong lVar16;
  undefined1 (*pauVar17) [16];
  ulonglong uVar18;
  uint *puVar19;
  undefined **local_d0;
  uint *local_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  longlong *local_98;
  int local_8c;
  undefined1 (*local_88) [16];
  longlong local_80;
  longlong local_78;
  uint *local_70;
  undefined *local_68;
  undefined **local_60;
  
  local_68 = *param_1;
  local_98 = (longlong *)param_1[2];
  local_80 = param_3;
  local_78 = param_4;
  if (local_98 == (longlong *)0x0) {
    if ((param_1[0x14] == (undefined *)0x0) && ((local_68[0x5c] & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    local_98 = FUN_1400119b0((longlong *)param_1);
  }
  local_8c = 0;
  if (param_8 < 0) {
    bVar2 = *(byte *)((longlong)param_5 + 0x2c);
    local_8c = (int)local_98[0x13];
    if (local_8c < *(int *)((longlong)local_98 + 0x9c)) {
      lVar13 = (longlong)local_8c;
      *(int *)(local_98 + 0x13) = local_8c + 1;
      lVar16 = local_98[0x12];
      *(undefined4 *)(lVar16 + lVar13 * 0x18) = 0x30;
      *(uint *)(lVar16 + 4 + lVar13 * 0x18) = (uint)bVar2;
      puVar1 = (undefined8 *)(lVar16 + 8 + lVar13 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
    }
    else {
      local_8c = FUN_1400535b0((longlong)local_98,0x30,(uint)bVar2,0,0);
    }
  }
  local_70 = param_2;
  local_60 = param_1;
  if ((int)param_5[5] < 1) {
    puVar5 = (uint *)0x0;
  }
  else {
    local_88 = (undefined1 (*) [16])(param_5 + 8);
    puVar5 = (uint *)0x0;
    lVar16 = 0;
    pauVar17 = param_6;
    do {
      if (local_78 == 0) {
        uVar15 = 0xffff;
      }
      else {
        uVar15 = *(ushort *)(*(longlong *)(local_78 + 8) + lVar16 * 2);
      }
      pauVar6 = FUN_1400b7140((longlong *)param_1,local_80,param_7,uVar15);
      pauVar7 = pauVar17;
      if (param_6 == (undefined1 (*) [16])0x0) {
        pauVar7 = local_88;
      }
      puVar1 = *(undefined8 **)(*(longlong *)(*param_5 + 8) + (longlong)*(short *)*pauVar7 * 0x18);
      if (puVar1 == (undefined8 *)0x0) {
        uVar18 = 0;
      }
      else {
        uVar4 = FUN_1400d1d60((longlong)puVar1);
        uVar18 = (ulonglong)(uVar4 & 0x3fffffff);
      }
      pcVar8 = (char *)FUN_14001cfd0((longlong)local_68,(ulonglong)((int)uVar18 + 0x49));
      if (pcVar8 != (char *)0x0) {
        pcVar8[0] = '\0';
        pcVar8[1] = '\0';
        pcVar8[2] = '\0';
        pcVar8[3] = '\0';
        pcVar8[4] = '\0';
        pcVar8[5] = '\0';
        pcVar8[6] = '\0';
        pcVar8[7] = '\0';
        pcVar8[8] = '\0';
        pcVar8[9] = '\0';
        pcVar8[10] = '\0';
        pcVar8[0xb] = '\0';
        pcVar8[0xc] = '\0';
        pcVar8[0xd] = '\0';
        pcVar8[0xe] = '\0';
        pcVar8[0xf] = '\0';
        pcVar8[0x30] = '\0';
        pcVar8[0x31] = '\0';
        pcVar8[0x32] = '\0';
        pcVar8[0x33] = '\0';
        pcVar8[0x34] = '\0';
        pcVar8[0x35] = '\0';
        pcVar8[0x36] = '\0';
        pcVar8[0x37] = '\0';
        pcVar8[0x38] = '\0';
        pcVar8[0x39] = '\0';
        pcVar8[0x3a] = '\0';
        pcVar8[0x3b] = '\0';
        pcVar8[0x3c] = '\0';
        pcVar8[0x3d] = '\0';
        pcVar8[0x3e] = '\0';
        pcVar8[0x3f] = '\0';
        pcVar8[0x20] = '\0';
        pcVar8[0x21] = '\0';
        pcVar8[0x22] = '\0';
        pcVar8[0x23] = '\0';
        pcVar8[0x24] = '\0';
        pcVar8[0x25] = '\0';
        pcVar8[0x26] = '\0';
        pcVar8[0x27] = '\0';
        pcVar8[0x28] = '\0';
        pcVar8[0x29] = '\0';
        pcVar8[0x2a] = '\0';
        pcVar8[0x2b] = '\0';
        pcVar8[0x2c] = '\0';
        pcVar8[0x2d] = '\0';
        pcVar8[0x2e] = '\0';
        pcVar8[0x2f] = '\0';
        pcVar8[0x10] = '\0';
        pcVar8[0x11] = '\0';
        pcVar8[0x12] = '\0';
        pcVar8[0x13] = '\0';
        pcVar8[0x14] = '\0';
        pcVar8[0x15] = '\0';
        pcVar8[0x16] = '\0';
        pcVar8[0x17] = '\0';
        pcVar8[0x18] = '\0';
        pcVar8[0x19] = '\0';
        pcVar8[0x1a] = '\0';
        pcVar8[0x1b] = '\0';
        pcVar8[0x1c] = '\0';
        pcVar8[0x1d] = '\0';
        pcVar8[0x1e] = '\0';
        pcVar8[0x1f] = '\0';
        pcVar8[0x40] = '\0';
        pcVar8[0x41] = '\0';
        pcVar8[0x42] = '\0';
        pcVar8[0x43] = '\0';
        pcVar8[0x44] = '\0';
        pcVar8[0x45] = '\0';
        pcVar8[0x46] = '\0';
        pcVar8[0x47] = '\0';
        *pcVar8 = ';';
        pcVar8[0x32] = -1;
        pcVar8[0x33] = -1;
        *(char **)(pcVar8 + 8) = pcVar8 + 0x48;
        if ((int)uVar18 == 0) {
          uVar18 = 0;
        }
        else {
          FUN_1400d2d90((undefined8 *)(pcVar8 + 0x48),puVar1,uVar18);
        }
        pcVar8[uVar18 + 0x48] = '\0';
        pcVar8[0x28] = '\x01';
        pcVar8[0x29] = '\0';
        pcVar8[0x2a] = '\0';
        pcVar8[0x2b] = '\0';
      }
      param_1 = local_60;
      pcVar8 = (char *)FUN_14005c270((longlong *)local_60,0x35,(char *)pauVar6,pcVar8);
      puVar5 = (uint *)FUN_140068ef0((longlong *)param_1,(char *)puVar5,pcVar8);
      lVar16 = lVar16 + 1;
      pauVar17 = (undefined1 (*) [16])(*pauVar17 + 4);
    } while (lVar16 < (int)param_5[5]);
  }
  puVar19 = local_70;
  plVar3 = local_98;
  if ((0 < param_8) && (local_80 == *param_5)) {
    if ((*(byte *)(local_80 + 0x30) & 0x80) == 0) {
      pcVar8 = (char *)FUN_14001cfd0((longlong)*param_1,0x49);
      if (pcVar8 != (char *)0x0) {
        pcVar8[0] = '\0';
        pcVar8[1] = '\0';
        pcVar8[2] = '\0';
        pcVar8[3] = '\0';
        pcVar8[4] = '\0';
        pcVar8[5] = '\0';
        pcVar8[6] = '\0';
        pcVar8[7] = '\0';
        pcVar8[8] = '\0';
        pcVar8[9] = '\0';
        pcVar8[10] = '\0';
        pcVar8[0xb] = '\0';
        pcVar8[0xc] = '\0';
        pcVar8[0xd] = '\0';
        pcVar8[0xe] = '\0';
        pcVar8[0xf] = '\0';
        pcVar8[0x30] = '\0';
        pcVar8[0x31] = '\0';
        pcVar8[0x32] = '\0';
        pcVar8[0x33] = '\0';
        pcVar8[0x34] = '\0';
        pcVar8[0x35] = '\0';
        pcVar8[0x36] = '\0';
        pcVar8[0x37] = '\0';
        pcVar8[0x38] = '\0';
        pcVar8[0x39] = '\0';
        pcVar8[0x3a] = '\0';
        pcVar8[0x3b] = '\0';
        pcVar8[0x3c] = '\0';
        pcVar8[0x3d] = '\0';
        pcVar8[0x3e] = '\0';
        pcVar8[0x3f] = '\0';
        pcVar8[0x20] = '\0';
        pcVar8[0x21] = '\0';
        pcVar8[0x22] = '\0';
        pcVar8[0x23] = '\0';
        pcVar8[0x24] = '\0';
        pcVar8[0x25] = '\0';
        pcVar8[0x26] = '\0';
        pcVar8[0x27] = '\0';
        pcVar8[0x28] = '\0';
        pcVar8[0x29] = '\0';
        pcVar8[0x2a] = '\0';
        pcVar8[0x2b] = '\0';
        pcVar8[0x2c] = '\0';
        pcVar8[0x2d] = '\0';
        pcVar8[0x2e] = '\0';
        pcVar8[0x2f] = '\0';
        pcVar8[0x10] = '\0';
        pcVar8[0x11] = '\0';
        pcVar8[0x12] = '\0';
        pcVar8[0x13] = '\0';
        pcVar8[0x14] = '\0';
        pcVar8[0x15] = '\0';
        pcVar8[0x16] = '\0';
        pcVar8[0x17] = '\0';
        pcVar8[0x18] = '\0';
        pcVar8[0x19] = '\0';
        pcVar8[0x1a] = '\0';
        pcVar8[0x1b] = '\0';
        pcVar8[0x1c] = '\0';
        pcVar8[0x1d] = '\0';
        pcVar8[0x1e] = '\0';
        pcVar8[0x1f] = '\0';
        pcVar8[0x40] = '\0';
        pcVar8[0x41] = '\0';
        pcVar8[0x42] = '\0';
        pcVar8[0x43] = '\0';
        pcVar8[0x44] = '\0';
        pcVar8[0x45] = '\0';
        pcVar8[0x46] = '\0';
        pcVar8[0x47] = '\0';
        pcVar8[0] = -0x51;
        pcVar8[1] = 'D';
        pcVar8[0x32] = -1;
        pcVar8[0x33] = -1;
        *(char **)(pcVar8 + 8) = pcVar8 + 0x48;
        pcVar8[0x48] = '\0';
        pcVar8[0x28] = '\x01';
        pcVar8[0x29] = '\0';
        pcVar8[0x2a] = '\0';
        pcVar8[0x2b] = '\0';
        *(int *)(pcVar8 + 0x2c) = param_7;
      }
      uVar4 = puVar19[0x13];
      pcVar9 = (char *)FUN_14001cfd0((longlong)local_68,0x49);
      if (pcVar9 != (char *)0x0) {
        pcVar9[0] = '\0';
        pcVar9[1] = '\0';
        pcVar9[2] = '\0';
        pcVar9[3] = '\0';
        pcVar9[4] = '\0';
        pcVar9[5] = '\0';
        pcVar9[6] = '\0';
        pcVar9[7] = '\0';
        pcVar9[8] = '\0';
        pcVar9[9] = '\0';
        pcVar9[10] = '\0';
        pcVar9[0xb] = '\0';
        pcVar9[0xc] = '\0';
        pcVar9[0xd] = '\0';
        pcVar9[0xe] = '\0';
        pcVar9[0xf] = '\0';
        pcVar9[0x20] = '\0';
        pcVar9[0x21] = '\0';
        pcVar9[0x22] = '\0';
        pcVar9[0x23] = '\0';
        pcVar9[0x24] = '\0';
        pcVar9[0x25] = '\0';
        pcVar9[0x26] = '\0';
        pcVar9[0x27] = '\0';
        pcVar9[0x28] = '\0';
        pcVar9[0x29] = '\0';
        pcVar9[0x2a] = '\0';
        pcVar9[0x2b] = '\0';
        pcVar9[0x2c] = '\0';
        pcVar9[0x2d] = '\0';
        pcVar9[0x2e] = '\0';
        pcVar9[0x2f] = '\0';
        pcVar9[0x30] = '\0';
        pcVar9[0x31] = '\0';
        pcVar9[0x32] = '\0';
        pcVar9[0x33] = '\0';
        pcVar9[0x34] = '\0';
        pcVar9[0x35] = '\0';
        pcVar9[0x36] = '\0';
        pcVar9[0x37] = '\0';
        pcVar9[0x38] = '\0';
        pcVar9[0x39] = '\0';
        pcVar9[0x3a] = '\0';
        pcVar9[0x3b] = '\0';
        pcVar9[0x3c] = '\0';
        pcVar9[0x3d] = '\0';
        pcVar9[0x3e] = '\0';
        pcVar9[0x3f] = '\0';
        pcVar9[0x10] = '\0';
        pcVar9[0x11] = '\0';
        pcVar9[0x12] = '\0';
        pcVar9[0x13] = '\0';
        pcVar9[0x14] = '\0';
        pcVar9[0x15] = '\0';
        pcVar9[0x16] = '\0';
        pcVar9[0x17] = '\0';
        pcVar9[0x18] = '\0';
        pcVar9[0x19] = '\0';
        pcVar9[0x1a] = '\0';
        pcVar9[0x1b] = '\0';
        pcVar9[0x1c] = '\0';
        pcVar9[0x1d] = '\0';
        pcVar9[0x1e] = '\0';
        pcVar9[0x1f] = '\0';
        *pcVar9 = -0x5a;
        *(char **)(pcVar9 + 8) = pcVar9 + 0x48;
        pcVar9[0x48] = '\0';
        pcVar9[0x28] = '\x01';
        pcVar9[0x29] = '\0';
        pcVar9[0x2a] = '\0';
        pcVar9[0x2b] = '\0';
        *(longlong *)(pcVar9 + 0x40) = local_80;
        *(uint *)(pcVar9 + 0x2c) = uVar4;
        pcVar9[0x30] = -1;
        pcVar9[0x31] = -1;
        pcVar9[0x32] = -1;
        pcVar9[0x33] = -1;
      }
      pcVar9 = (char *)FUN_14005c270((longlong *)param_1,0x34,pcVar8,pcVar9);
    }
    else {
      if (*(short *)(local_78 + 0x5e) == 0) {
        pcVar8 = (char *)0x0;
      }
      else {
        pcVar8 = (char *)0x0;
        uVar18 = 0;
        do {
          lVar16 = local_80;
          uVar15 = *(ushort *)(*(longlong *)(local_78 + 8) + uVar18 * 2);
          local_88 = FUN_1400b7140((longlong *)param_1,local_80,param_7,uVar15);
          puVar1 = *(undefined8 **)(*(longlong *)(lVar16 + 8) + (longlong)(short)uVar15 * 0x18);
          uVar14 = 0;
          if (puVar1 != (undefined8 *)0x0) {
            uVar4 = FUN_1400d1d60((longlong)puVar1);
            uVar14 = (ulonglong)(uVar4 & 0x3fffffff);
          }
          pcVar9 = (char *)FUN_14001cfd0((longlong)local_68,(ulonglong)((int)uVar14 + 0x49));
          if (pcVar9 != (char *)0x0) {
            pcVar9[0] = '\0';
            pcVar9[1] = '\0';
            pcVar9[2] = '\0';
            pcVar9[3] = '\0';
            pcVar9[4] = '\0';
            pcVar9[5] = '\0';
            pcVar9[6] = '\0';
            pcVar9[7] = '\0';
            pcVar9[8] = '\0';
            pcVar9[9] = '\0';
            pcVar9[10] = '\0';
            pcVar9[0xb] = '\0';
            pcVar9[0xc] = '\0';
            pcVar9[0xd] = '\0';
            pcVar9[0xe] = '\0';
            pcVar9[0xf] = '\0';
            pcVar9[0x30] = '\0';
            pcVar9[0x31] = '\0';
            pcVar9[0x32] = '\0';
            pcVar9[0x33] = '\0';
            pcVar9[0x34] = '\0';
            pcVar9[0x35] = '\0';
            pcVar9[0x36] = '\0';
            pcVar9[0x37] = '\0';
            pcVar9[0x38] = '\0';
            pcVar9[0x39] = '\0';
            pcVar9[0x3a] = '\0';
            pcVar9[0x3b] = '\0';
            pcVar9[0x3c] = '\0';
            pcVar9[0x3d] = '\0';
            pcVar9[0x3e] = '\0';
            pcVar9[0x3f] = '\0';
            pcVar9[0x20] = '\0';
            pcVar9[0x21] = '\0';
            pcVar9[0x22] = '\0';
            pcVar9[0x23] = '\0';
            pcVar9[0x24] = '\0';
            pcVar9[0x25] = '\0';
            pcVar9[0x26] = '\0';
            pcVar9[0x27] = '\0';
            pcVar9[0x28] = '\0';
            pcVar9[0x29] = '\0';
            pcVar9[0x2a] = '\0';
            pcVar9[0x2b] = '\0';
            pcVar9[0x2c] = '\0';
            pcVar9[0x2d] = '\0';
            pcVar9[0x2e] = '\0';
            pcVar9[0x2f] = '\0';
            pcVar9[0x10] = '\0';
            pcVar9[0x11] = '\0';
            pcVar9[0x12] = '\0';
            pcVar9[0x13] = '\0';
            pcVar9[0x14] = '\0';
            pcVar9[0x15] = '\0';
            pcVar9[0x16] = '\0';
            pcVar9[0x17] = '\0';
            pcVar9[0x18] = '\0';
            pcVar9[0x19] = '\0';
            pcVar9[0x1a] = '\0';
            pcVar9[0x1b] = '\0';
            pcVar9[0x1c] = '\0';
            pcVar9[0x1d] = '\0';
            pcVar9[0x1e] = '\0';
            pcVar9[0x1f] = '\0';
            pcVar9[0x40] = '\0';
            pcVar9[0x41] = '\0';
            pcVar9[0x42] = '\0';
            pcVar9[0x43] = '\0';
            pcVar9[0x44] = '\0';
            pcVar9[0x45] = '\0';
            pcVar9[0x46] = '\0';
            pcVar9[0x47] = '\0';
            *pcVar9 = ';';
            pcVar9[0x32] = -1;
            pcVar9[0x33] = -1;
            *(char **)(pcVar9 + 8) = pcVar9 + 0x48;
            if ((int)uVar14 == 0) {
              uVar14 = 0;
            }
            else {
              FUN_1400d2d90((undefined8 *)(pcVar9 + 0x48),puVar1,uVar14);
            }
            pcVar9[uVar14 + 0x48] = '\0';
            pcVar9[0x28] = '\x01';
            pcVar9[0x29] = '\0';
            pcVar9[0x2a] = '\0';
            pcVar9[0x2b] = '\0';
          }
          param_1 = local_60;
          pcVar9 = (char *)FUN_14005c270((longlong *)local_60,0x2d,(char *)local_88,pcVar9);
          pcVar8 = FUN_140068ef0((longlong *)param_1,pcVar8,pcVar9);
          uVar18 = uVar18 + 1;
        } while (uVar18 < *(ushort *)(local_78 + 0x5e));
      }
      pcVar9 = (char *)FUN_14001cfd0((longlong)*param_1,0x48);
      param_1 = local_60;
      puVar19 = local_70;
      if (pcVar9 == (char *)0x0) {
        if (pcVar8 == (char *)0x0) {
          pcVar9 = (char *)0x0;
        }
        else {
          FUN_14004fd70((longlong)*local_60,pcVar8);
          pcVar9 = (char *)0x0;
        }
      }
      else {
        pcVar9[0] = '\0';
        pcVar9[1] = '\0';
        pcVar9[2] = '\0';
        pcVar9[3] = '\0';
        pcVar9[4] = '\0';
        pcVar9[5] = '\0';
        pcVar9[6] = '\0';
        pcVar9[7] = '\0';
        pcVar9[8] = '\0';
        pcVar9[9] = '\0';
        pcVar9[10] = '\0';
        pcVar9[0xb] = '\0';
        pcVar9[0xc] = '\0';
        pcVar9[0xd] = '\0';
        pcVar9[0xe] = '\0';
        pcVar9[0xf] = '\0';
        pcVar9[0x30] = '\0';
        pcVar9[0x31] = '\0';
        pcVar9[0x32] = '\0';
        pcVar9[0x33] = '\0';
        pcVar9[0x34] = '\0';
        pcVar9[0x35] = '\0';
        pcVar9[0x36] = '\0';
        pcVar9[0x37] = '\0';
        pcVar9[0x38] = '\0';
        pcVar9[0x39] = '\0';
        pcVar9[0x3a] = '\0';
        pcVar9[0x3b] = '\0';
        pcVar9[0x3c] = '\0';
        pcVar9[0x3d] = '\0';
        pcVar9[0x3e] = '\0';
        pcVar9[0x3f] = '\0';
        pcVar9[0x20] = '\0';
        pcVar9[0x21] = '\0';
        pcVar9[0x22] = '\0';
        pcVar9[0x23] = '\0';
        pcVar9[0x24] = '\0';
        pcVar9[0x25] = '\0';
        pcVar9[0x26] = '\0';
        pcVar9[0x27] = '\0';
        pcVar9[0x28] = '\0';
        pcVar9[0x29] = '\0';
        pcVar9[0x2a] = '\0';
        pcVar9[0x2b] = '\0';
        pcVar9[0x2c] = '\0';
        pcVar9[0x2d] = '\0';
        pcVar9[0x2e] = '\0';
        pcVar9[0x2f] = '\0';
        pcVar9[0x10] = '\0';
        pcVar9[0x11] = '\0';
        pcVar9[0x12] = '\0';
        pcVar9[0x13] = '\0';
        pcVar9[0x14] = '\0';
        pcVar9[0x15] = '\0';
        pcVar9[0x16] = '\0';
        pcVar9[0x17] = '\0';
        pcVar9[0x18] = '\0';
        pcVar9[0x19] = '\0';
        pcVar9[0x1a] = '\0';
        pcVar9[0x1b] = '\0';
        pcVar9[0x1c] = '\0';
        pcVar9[0x1d] = '\0';
        pcVar9[0x1e] = '\0';
        pcVar9[0x1f] = '\0';
        pcVar9[0x40] = '\0';
        pcVar9[0x41] = '\0';
        pcVar9[0x42] = '\0';
        pcVar9[0x43] = '\0';
        pcVar9[0x44] = '\0';
        pcVar9[0x45] = '\0';
        pcVar9[0x46] = '\0';
        pcVar9[0x47] = '\0';
        *pcVar9 = '\x13';
        pcVar9[0x32] = -1;
        pcVar9[0x33] = -1;
        if (pcVar8 != (char *)0x0) {
          *(char **)(pcVar9 + 0x10) = pcVar8;
          *(uint *)(pcVar9 + 4) = *(uint *)(pcVar8 + 4) & 0x200104;
        }
        FUN_1400bf660((longlong)pcVar9);
        param_1 = local_60;
        if (*(int *)(*local_60 + 0x94) < *(int *)(pcVar9 + 0x28)) {
          FUN_1400117e0((longlong *)local_60);
        }
      }
    }
    puVar5 = (uint *)FUN_140068ef0((longlong *)param_1,(char *)puVar5,pcVar9);
  }
  local_b0 = 0;
  uStack_a8 = 0;
  local_c0 = 0;
  uStack_b8 = 0;
  local_a0 = 0;
  local_d0 = param_1;
  local_c8 = puVar19;
  FUN_140082ca0(&local_d0,(longlong)puVar5);
  if (*(int *)(param_1 + 6) == 0) {
    plVar10 = FUN_140091ff0(param_1,puVar19,puVar5,(int *)0x0,(int *)0x0,0,0);
    bVar2 = *(byte *)((longlong)param_5 + 0x2c);
    iVar11 = (int)plVar3[0x13];
    lVar16 = (longlong)iVar11;
    if (iVar11 < *(int *)((longlong)plVar3 + 0x9c)) {
      *(int *)(plVar3 + 0x13) = iVar11 + 1;
      lVar13 = plVar3[0x12];
      *(undefined4 *)(lVar13 + lVar16 * 0x18) = 0x9c;
      *(uint *)(lVar13 + 4 + lVar16 * 0x18) = (uint)bVar2;
      *(int *)(lVar13 + 8 + lVar16 * 0x18) = param_8;
      *(undefined4 *)(lVar13 + 0xc + lVar16 * 0x18) = 0;
      *(undefined8 *)(lVar13 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar3,0x9c,(uint)bVar2,param_8,0);
    }
    if (plVar10 != (longlong *)0x0) {
      FUN_140096800(plVar10);
    }
  }
  if (puVar5 != (uint *)0x0) {
    FUN_14004fd70((longlong)local_68,(char *)puVar5);
  }
  if (local_8c != 0) {
    iVar11 = (int)plVar3[0x13] + -1;
    if (local_8c == iVar11) {
      *(int *)(plVar3 + 0x13) = local_8c;
    }
    else {
      if (*(char *)(*plVar3 + 99) == '\0') {
        if (-1 < local_8c) {
          iVar11 = local_8c;
        }
        puVar12 = (undefined1 *)((longlong)iVar11 * 0x18 + plVar3[0x12]);
      }
      else {
        puVar12 = &DAT_14011eb68;
      }
      *(int *)(puVar12 + 8) = (int)plVar3[0x13];
    }
  }
  return;
}

