
undefined8 FUN_140010660(undefined4 *param_1)

{
  ulonglong uVar1;
  undefined4 uVar2;
  uint uVar3;
  longlong lVar4;
  ulonglong uVar5;
  undefined8 uVar6;
  ulonglong *puVar7;
  ulonglong *puVar8;
  ushort uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dc_01;
  undefined4 extraout_XMM0_Dc_02;
  undefined4 extraout_XMM0_Dc_03;
  undefined4 extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined4 extraout_XMM0_Dd_01;
  undefined4 extraout_XMM0_Dd_02;
  undefined4 extraout_XMM0_Dd_03;
  uint uVar12;
  undefined1 local_1a8 [16];
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 uStack_190;
  uint uStack_18c;
  undefined4 local_188;
  undefined4 uStack_184;
  undefined4 uStack_180;
  uint uStack_17c;
  ulonglong local_178 [2];
  undefined1 local_168 [16];
  ulonglong local_158 [2];
  undefined1 local_148 [16];
  undefined4 local_138;
  undefined4 uStack_134;
  undefined4 uStack_130;
  uint uStack_12c;
  undefined1 local_128 [16];
  ulonglong local_118 [2];
  undefined4 local_108;
  undefined4 uStack_104;
  undefined4 uStack_100;
  uint uStack_fc;
  undefined1 local_f8 [16];
  undefined1 local_e8 [16];
  ulonglong local_d8 [2];
  undefined1 local_c8 [16];
  ulonglong local_b8 [2];
  undefined1 local_a8 [16];
  ulonglong local_98 [2];
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  uint uStack_7c;
  undefined1 local_78 [16];
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 uStack_60;
  uint uStack_5c;
  ulonglong local_58 [2];
  undefined1 *local_48;
  undefined1 **local_40;
  
  uVar10 = *param_1;
  uVar11 = param_1[1];
  uVar2 = (undefined4)*(longlong *)(param_1 + 2);
  uVar3 = param_1[3];
  lVar4 = *(longlong *)(param_1 + 2);
  uVar9 = (ushort)((ulonglong)lVar4 >> 0x30) & 0x7fff;
  if (0x406e < uVar9) goto LAB_140010820;
  uVar12 = uVar3 & 0x7fffffff;
  local_178[0] = 0;
  local_178[1] = 0x406f000000000000;
  local_198 = uVar10;
  uStack_194 = uVar11;
  uStack_190 = uVar2;
  uStack_18c = uVar3;
  local_188 = uVar10;
  uStack_184 = uVar11;
  uStack_180 = uVar2;
  uStack_17c = uVar12;
  uVar1 = FUN_140020540((ulonglong *)&local_188,local_178);
  if (uVar9 < 0x3ffe) {
    local_1a8._8_4_ = extraout_XMM0_Dc;
    local_1a8._0_8_ = uVar1;
    local_1a8._12_4_ = extraout_XMM0_Dd;
    local_48 = local_1a8;
    local_40 = &local_48;
    local_58[0] = 0;
    local_58[1] = 0;
    local_68 = uVar10;
    uStack_64 = uVar11;
    uStack_60 = uVar2;
    uStack_5c = uVar3;
    uVar1 = FUN_14001e690((ulonglong *)&local_68,local_58);
    uVar10 = (undefined4)uVar1;
    uVar11 = (undefined4)(uVar1 >> 0x20);
    goto LAB_140010820;
  }
  local_118[0] = 0;
  local_118[1] = 0xc06f000000000000;
  local_128._8_4_ = extraout_XMM0_Dc;
  local_128._0_8_ = uVar1;
  local_128._12_4_ = extraout_XMM0_Dd;
  uVar1 = FUN_140020540((ulonglong *)local_128,local_118);
  local_148._8_4_ = extraout_XMM0_Dc_00;
  local_148._0_8_ = uVar1;
  local_148._12_4_ = extraout_XMM0_Dd_00;
  local_138 = uVar10;
  uStack_134 = uVar11;
  uStack_130 = uVar2;
  uStack_12c = uVar12;
  uVar1 = FUN_14001f460((ulonglong *)local_148,&local_138);
  local_158[0] = 0;
  local_158[1] = 0x3ffe000000000000;
  local_168._8_4_ = extraout_XMM0_Dc_01;
  local_168._0_8_ = uVar1;
  local_168._12_4_ = extraout_XMM0_Dd_01;
  uVar5 = FUN_1400206e0((ulonglong *)local_168,local_158);
  if ((int)uVar5 < 1) {
    local_d8[0] = 0;
    local_d8[1] = 0xbffe000000000000;
    local_e8._8_4_ = extraout_XMM0_Dc_01;
    local_e8._0_8_ = uVar1;
    local_e8._12_4_ = extraout_XMM0_Dd_01;
    uVar6 = FUN_1400207b0((ulonglong *)local_e8,local_d8);
    local_f8._8_4_ = extraout_XMM0_Dc_01;
    local_f8._0_8_ = uVar1;
    local_f8._12_4_ = extraout_XMM0_Dd_01;
    local_108 = uVar10;
    uStack_104 = uVar11;
    uStack_100 = uVar2;
    uStack_fc = uVar12;
    uVar1 = FUN_140020540((ulonglong *)&local_108,(ulonglong *)local_f8);
    uVar10 = (undefined4)uVar1;
    uVar11 = (undefined4)(uVar1 >> 0x20);
    if ((int)uVar6 < 1) {
      local_b8[0] = 0;
      local_b8[1] = 0x3fff000000000000;
      local_c8._8_4_ = extraout_XMM0_Dc_03;
      local_c8._0_8_ = uVar1;
      local_c8._12_4_ = extraout_XMM0_Dd_03;
      puVar7 = (ulonglong *)local_c8;
      puVar8 = local_b8;
      goto LAB_14001080f;
    }
  }
  else {
    local_78._8_4_ = extraout_XMM0_Dc_01;
    local_78._0_8_ = uVar1;
    local_78._12_4_ = extraout_XMM0_Dd_01;
    local_88 = uVar10;
    uStack_84 = uVar11;
    uStack_80 = uVar2;
    uStack_7c = uVar12;
    uVar1 = FUN_140020540((ulonglong *)&local_88,(ulonglong *)local_78);
    local_98[0] = 0;
    local_98[1] = 0xbfff000000000000;
    local_a8._8_4_ = extraout_XMM0_Dc_02;
    local_a8._0_8_ = uVar1;
    local_a8._12_4_ = extraout_XMM0_Dd_02;
    puVar7 = (ulonglong *)local_a8;
    puVar8 = local_98;
LAB_14001080f:
    uVar1 = FUN_140020540(puVar7,puVar8);
    uVar10 = (undefined4)uVar1;
    uVar11 = (undefined4)(uVar1 >> 0x20);
  }
  if (lVar4 < 0) {
  }
LAB_140010820:
  return CONCAT44(uVar11,uVar10);
}

