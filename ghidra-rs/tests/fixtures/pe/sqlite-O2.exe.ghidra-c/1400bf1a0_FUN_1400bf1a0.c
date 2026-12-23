
ulonglong FUN_1400bf1a0(longlong *param_1,longlong param_2,undefined8 *param_3)

{
  short sVar1;
  uint uVar2;
  bool bVar3;
  char cVar4;
  ulonglong uVar5;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  undefined7 extraout_var_01;
  ushort uVar6;
  ulonglong uVar7;
  longlong lVar8;
  byte *pbVar9;
  uint *puVar10;
  longlong *local_160;
  longlong local_158;
  undefined8 local_150;
  undefined8 uStack_148;
  undefined8 local_140;
  undefined8 uStack_138;
  undefined8 local_130;
  byte local_128 [8];
  undefined8 uStack_120;
  byte *local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  byte abStack_e0 [40];
  longlong local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined1 local_98 [16];
  uint *local_88;
  ulonglong local_80;
  ulonglong local_78;
  longlong local_70;
  uint *local_68;
  undefined8 *local_60;
  
  local_150 = 0;
  uStack_148 = 0;
  local_140 = 0;
  uStack_138 = 0;
  local_130 = 0;
  uVar7 = 0;
  local_160 = param_1;
  local_158 = param_2;
  local_70 = param_2;
  do {
    if ((int *)*param_3 == (int *)0x0) {
      return 0;
    }
    uVar5 = FUN_140082d90(&local_160,(int *)*param_3);
    if ((int)uVar5 != 0) {
      return uVar5 & 0xffffffff;
    }
    bVar3 = FUN_140082ca0(&local_160,param_3[1]);
    if ((int)CONCAT71(extraout_var,bVar3) != 0) {
      return 1;
    }
    puVar10 = (uint *)*param_3;
    uVar2 = *(uint *)(local_70 + 0x4c);
    if (((((*(byte *)(*(longlong *)(local_70 + 0x28) + 0x30) & 0x80) != 0) || (*puVar10 != 1)) ||
        (**(char **)(puVar10 + 2) != -0x5a)) || (*(short *)(*(char **)(puVar10 + 2) + 0x30) != -1))
    {
      uStack_120 = 0;
      uStack_110 = 0;
      local_e8 = 0;
      uStack_b0 = 0;
      local_a8 = 0;
      uStack_a0 = 0;
      abStack_e0[0x18] = 0;
      abStack_e0[0x19] = 0;
      abStack_e0[0x1a] = 0;
      abStack_e0[0x1b] = 0;
      abStack_e0[0x1c] = 0;
      abStack_e0[0x1d] = 0;
      abStack_e0[0x1e] = 0;
      abStack_e0[0x1f] = 0;
      abStack_e0[0x20] = 0;
      abStack_e0[0x21] = 0;
      abStack_e0[0x22] = 0;
      abStack_e0[0x23] = 0;
      abStack_e0[0x24] = 0;
      abStack_e0[0x25] = 0;
      abStack_e0[0x26] = 0;
      abStack_e0[0x27] = 0;
      abStack_e0[8] = 0;
      abStack_e0[9] = 0;
      abStack_e0[10] = 0;
      abStack_e0[0xb] = 0;
      abStack_e0[0xc] = 0;
      abStack_e0[0xd] = 0;
      abStack_e0[0xe] = 0;
      abStack_e0[0xf] = 0;
      abStack_e0[0x10] = 0;
      abStack_e0[0x11] = 0;
      abStack_e0[0x12] = 0;
      abStack_e0[0x13] = 0;
      abStack_e0[0x14] = 0;
      abStack_e0[0x15] = 0;
      abStack_e0[0x16] = 0;
      abStack_e0[0x17] = 0;
      local_f8 = 0;
      uStack_f0 = 0;
      local_108 = 0;
      uStack_100 = 0;
      local_128[0] = 0x70;
      local_128[1] = 0;
      local_128[2] = 0;
      local_128[3] = 0;
      local_128[4] = 0;
      local_128[5] = 0;
      local_128[6] = 0;
      local_128[7] = 0;
      local_118 = abStack_e0;
      abStack_e0[0] = 0xa6;
      abStack_e0[1] = 0;
      abStack_e0[2] = 0;
      abStack_e0[3] = 0;
      abStack_e0[4] = 0;
      abStack_e0[5] = 0;
      abStack_e0[6] = 0;
      abStack_e0[7] = 0;
      local_b8 = (ulonglong)uVar2 << 0x20;
      lVar8 = *(longlong *)(*(longlong *)(local_70 + 0x28) + 0x10);
      local_78 = uVar7;
      local_68 = puVar10;
      local_60 = param_3;
      if (lVar8 != 0) {
        local_88 = puVar10 + 2;
        do {
          if ((*(char *)(lVar8 + 0x62) != '\0') &&
             (uVar6 = *(ushort *)(lVar8 + 0x5e), *local_68 == (uint)uVar6)) {
            if (*(byte **)(lVar8 + 0x48) != (byte *)0x0) {
              if (((byte *)local_60[1] == (byte *)0x0) ||
                 (cVar4 = FUN_14007c680(param_1,(byte *)local_60[1],*(byte **)(lVar8 + 0x48),
                                        (ulonglong)uVar2), (int)CONCAT71(extraout_var_00,cVar4) != 0
                 )) goto LAB_1400bf2d0;
              uVar6 = *(ushort *)(lVar8 + 0x5e);
            }
            if (uVar6 != 0) {
              local_80 = (ulonglong)uVar6;
              uVar7 = 0;
              do {
                uStack_120 = *(undefined8 *)(*(longlong *)(lVar8 + 0x40) + uVar7 * 8);
                sVar1 = *(short *)(*(longlong *)(lVar8 + 8) + uVar7 * 2);
                if (sVar1 == -2) {
                  pbVar9 = *(byte **)(*(longlong *)(lVar8 + 0x50) + 8 + uVar7 * 0x20);
                  if (*pbVar9 != 0x70) {
                    local_118 = pbVar9;
                    goto LAB_1400bf37c;
                  }
                }
                else {
                  local_118 = abStack_e0;
                  uStack_b0 = CONCAT62(uStack_b0._2_6_,sVar1);
LAB_1400bf37c:
                  pbVar9 = local_128;
                }
                uVar5 = local_80;
                puVar10 = local_88;
                while (cVar4 = FUN_14007c680(param_1,*(byte **)puVar10,pbVar9,(ulonglong)uVar2),
                      1 < (uint)CONCAT71(extraout_var_01,cVar4)) {
                  puVar10 = puVar10 + 8;
                  uVar5 = uVar5 - 1;
                  if (uVar5 == 0) goto LAB_1400bf2d0;
                }
                uVar7 = uVar7 + 1;
              } while (uVar7 != local_80);
            }
            local_60[7] = lVar8;
            break;
          }
LAB_1400bf2d0:
          lVar8 = *(longlong *)(lVar8 + 0x28);
        } while (lVar8 != 0);
      }
      param_3 = local_60;
      uVar7 = local_78;
      if (local_60[7] == 0) {
        if (((int)local_78 == 0) && (local_60[4] == 0)) {
          local_98[0] = 0;
        }
        else {
          FUN_140005f30(0x10,(longlong)local_98,(undefined1 (*) [16])&DAT_1401062bb,
                        (double)(ulonglong)((int)local_78 + 1));
        }
        FUN_1400117e0(param_1);
        return 1;
      }
    }
    param_3 = (undefined8 *)param_3[4];
    uVar7 = (ulonglong)((int)uVar7 + 1);
    if (param_3 == (undefined8 *)0x0) {
      return 0;
    }
  } while( true );
}

