
void FUN_14000d780(undefined4 *param_1,undefined4 *param_2,undefined4 *param_3)

{
  ulonglong uVar1;
  uint uVar2;
  undefined8 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 extraout_XMM0_Dc;
  undefined4 uVar9;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dc_01;
  undefined4 extraout_XMM0_Dc_02;
  undefined4 extraout_XMM0_Dc_03;
  undefined4 extraout_XMM0_Dc_04;
  undefined4 extraout_XMM0_Dc_05;
  uint extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  uint extraout_XMM0_Dd_01;
  uint extraout_XMM0_Dd_02;
  uint extraout_XMM0_Dd_03;
  uint extraout_XMM0_Dd_04;
  uint extraout_XMM0_Dd_05;
  uint uVar10;
  uint uVar11;
  ushort uStack_19a;
  undefined4 local_198;
  undefined4 uStack_194;
  undefined4 uStack_190;
  uint uStack_18c;
  ulonglong local_188 [2];
  undefined4 local_178;
  undefined4 uStack_174;
  undefined4 uStack_170;
  uint uStack_16c;
  ulonglong local_168 [2];
  ulonglong local_158;
  undefined8 uStack_150;
  ulonglong local_148 [2];
  ulonglong local_138;
  undefined8 uStack_130;
  undefined4 local_128;
  undefined4 uStack_124;
  undefined4 uStack_120;
  uint uStack_11c;
  ulonglong local_118 [2];
  undefined4 local_108;
  undefined4 uStack_104;
  undefined4 uStack_100;
  uint uStack_fc;
  ulonglong local_f8 [2];
  undefined4 local_e8;
  undefined4 uStack_e4;
  undefined4 uStack_e0;
  uint uStack_dc;
  ulonglong local_d8 [2];
  undefined4 local_c8;
  undefined4 uStack_c4;
  undefined4 uStack_c0;
  uint uStack_bc;
  ulonglong local_b8 [2];
  undefined4 local_a8;
  undefined4 uStack_a4;
  undefined4 uStack_a0;
  uint uStack_9c;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 uStack_90;
  uint uStack_8c;
  undefined1 local_88 [16];
  ulonglong local_78;
  undefined8 uStack_70;
  undefined1 *local_68;
  undefined1 **local_60;
  
  uVar5 = *param_1;
  uVar7 = param_1[1];
  uVar8 = param_1[2];
  uVar11 = param_1[3];
  uStack_19a = (ushort)(uVar11 >> 0x10);
  if ((uStack_19a & 0x7fff) == 0x7fff) {
    local_a8 = uVar5;
    uStack_a4 = uVar7;
    uStack_a0 = uVar8;
    uStack_9c = uVar11;
    local_98 = uVar5;
    uStack_94 = uVar7;
    uStack_90 = uVar8;
    uStack_8c = uVar11;
    uVar1 = FUN_14001e100((ulonglong *)&local_a8,&local_98);
    uVar6 = (undefined4)(uVar1 >> 0x20);
    uVar4 = (int)uVar1;
    uVar9 = extraout_XMM0_Dc;
    uVar10 = extraout_XMM0_Dd;
    uVar5 = (int)uVar1;
    uVar7 = uVar6;
    uVar8 = extraout_XMM0_Dc;
    uVar11 = extraout_XMM0_Dd;
  }
  else {
    uStack_18c = uVar11 & 0x7fffffff;
    local_188[0] = 0x8469898cc51701b8;
    local_188[1] = 0x3ffe921fb54442d1;
    local_198 = uVar5;
    uStack_194 = uVar7;
    uStack_190 = uVar8;
    uVar3 = FUN_14001f450((ulonglong *)&local_198,local_188);
    if ((int)uVar3 < 0) {
      if ((uStack_19a & 0x7fff) < 0x3f8f) {
        if ((uVar11 & 0x7fff0000) == 0) {
          local_d8[0] = 0;
          local_d8[1] = 0x3f87000000000000;
          local_e8 = uVar5;
          uStack_e4 = uVar7;
          uStack_e0 = uVar8;
          uStack_dc = uVar11;
          uVar1 = FUN_14001d330((ulonglong *)&local_e8,local_d8);
          local_88._8_4_ = extraout_XMM0_Dc_00;
          local_88._0_8_ = uVar1;
          local_88._12_4_ = extraout_XMM0_Dd_00;
          local_68 = local_88;
          local_60 = &local_68;
        }
        local_b8[0] = 0;
        local_b8[1] = 0x3fff000000000000;
        local_c8 = uVar5;
        uStack_c4 = uVar7;
        uStack_c0 = uVar8;
        uStack_bc = uVar11;
        uVar1 = FUN_14001f1e0((ulonglong *)&local_c8,local_b8);
        uVar4 = (int)uVar1;
        uVar6 = (int)(uVar1 >> 0x20);
        uVar9 = extraout_XMM0_Dc_01;
        uVar10 = extraout_XMM0_Dd_01;
      }
      else {
        local_118[0] = 0;
        local_118[1] = 0;
        local_128 = uVar5;
        uStack_124 = uVar7;
        uStack_120 = uVar8;
        uStack_11c = uVar11;
        uVar3 = FUN_14000e1c0((ulonglong *)&local_128,local_118,0);
        local_f8[0] = 0;
        local_f8[1] = 0;
        local_108 = uVar5;
        uStack_104 = uVar7;
        uStack_100 = uVar8;
        uStack_fc = uVar11;
        uVar1 = FUN_14000dd00((ulonglong *)&local_108,local_f8);
        uVar4 = (int)uVar1;
        uVar6 = (int)(uVar1 >> 0x20);
        uVar9 = extraout_XMM0_Dc_05;
        uVar10 = extraout_XMM0_Dd_05;
        uVar5 = (int)uVar3;
        uVar7 = (int)((ulonglong)uVar3 >> 0x20);
        uVar8 = extraout_XMM0_Dc_04;
        uVar11 = extraout_XMM0_Dd_04;
      }
    }
    else {
      local_178 = uVar5;
      uStack_174 = uVar7;
      uStack_170 = uVar8;
      uStack_16c = uVar11;
      uVar2 = FUN_14000a3b0((ulonglong *)&local_178,&local_88);
      local_158 = local_78;
      uStack_150 = uStack_70;
      local_168[0] = local_88._0_8_;
      local_168[1] = local_88._8_8_;
      uVar3 = FUN_14000e1c0(local_168,&local_158,1);
      uVar5 = (undefined4)uVar3;
      uVar7 = (undefined4)((ulonglong)uVar3 >> 0x20);
      local_138 = local_78;
      uStack_130 = uStack_70;
      local_148[0] = local_88._0_8_;
      local_148[1] = local_88._8_8_;
      uVar1 = FUN_14000dd00(local_148,&local_138);
      uVar8 = (undefined4)(uVar1 >> 0x20);
      uVar10 = extraout_XMM0_Dd_03;
      uVar11 = extraout_XMM0_Dd_02;
      switch(uVar2 & 3) {
      case 1:
        uVar10 = extraout_XMM0_Dd_02 ^ 0x80000000;
        uVar11 = extraout_XMM0_Dd_03;
        break;
      case 2:
        uVar11 = extraout_XMM0_Dd_02 ^ 0x80000000;
        uVar10 = extraout_XMM0_Dd_03 ^ 0x80000000;
      case 0:
        uVar4 = (int)uVar1;
        uVar6 = uVar8;
        uVar9 = extraout_XMM0_Dc_03;
        uVar8 = extraout_XMM0_Dc_02;
        goto LAB_14000d7ec;
      case 3:
        uVar11 = extraout_XMM0_Dd_03 ^ 0x80000000;
        uVar10 = extraout_XMM0_Dd_02;
      }
      uVar4 = uVar5;
      uVar6 = uVar7;
      uVar9 = extraout_XMM0_Dc_02;
      uVar5 = (int)uVar1;
      uVar7 = uVar8;
      uVar8 = extraout_XMM0_Dc_03;
    }
  }
LAB_14000d7ec:
  *param_2 = uVar5;
  param_2[1] = uVar7;
  param_2[2] = uVar8;
  param_2[3] = uVar11;
  *param_3 = uVar4;
  param_3[1] = uVar6;
  param_3[2] = uVar9;
  param_3[3] = uVar10;
  return;
}

