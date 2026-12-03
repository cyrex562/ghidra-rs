
ulonglong FUN_140014c50(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined8 uVar9;
  ulonglong uVar10;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dc_01;
  undefined4 extraout_XMM0_Dc_02;
  undefined4 extraout_XMM0_Dc_03;
  undefined4 extraout_XMM0_Dc_04;
  undefined4 extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined4 extraout_XMM0_Dd_01;
  undefined4 extraout_XMM0_Dd_02;
  undefined4 extraout_XMM0_Dd_03;
  undefined4 extraout_XMM0_Dd_04;
  undefined1 local_158 [16];
  ulonglong local_148 [2];
  undefined1 local_138 [16];
  undefined1 local_128 [16];
  ulonglong local_118;
  ulonglong uStack_110;
  undefined1 local_108 [16];
  undefined1 local_f8 [16];
  undefined1 local_e8 [16];
  ulonglong local_d8;
  ulonglong uStack_d0;
  undefined1 local_c8 [16];
  undefined1 local_b8 [16];
  ulonglong local_a8;
  ulonglong uStack_a0;
  ulonglong local_98;
  ulonglong uStack_90;
  ulonglong local_88;
  ulonglong uStack_80;
  ulonglong uStack_70;
  ulonglong uStack_60;
  
  uVar5 = *param_1;
  uVar6 = param_1[1];
  uVar7 = *param_2;
  uVar8 = param_2[1];
  local_98 = uVar5;
  uStack_90 = uVar6;
  local_88 = uVar7;
  uStack_80 = uVar8;
  uVar10 = FUN_14001f1e0(&local_98,&local_88);
  local_b8._8_4_ = extraout_XMM0_Dc;
  local_b8._0_8_ = uVar10;
  local_b8._12_4_ = extraout_XMM0_Dd;
  local_a8 = uVar5;
  uStack_a0 = uVar6;
  uVar1 = FUN_14001e100((ulonglong *)local_b8,(undefined4 *)&local_a8);
  local_f8._8_4_ = extraout_XMM0_Dc;
  local_f8._0_8_ = uVar10;
  local_f8._12_4_ = extraout_XMM0_Dd;
  local_e8._8_4_ = extraout_XMM0_Dc_00;
  local_e8._0_8_ = uVar1;
  local_e8._12_4_ = extraout_XMM0_Dd_00;
  uVar2 = FUN_14001e100((ulonglong *)local_f8,(undefined4 *)local_e8);
  local_108._8_4_ = extraout_XMM0_Dc_01;
  local_108._0_8_ = uVar2;
  local_108._12_4_ = extraout_XMM0_Dd_01;
  local_118 = uVar5;
  uStack_110 = uVar6;
  uVar2 = FUN_14001e100(&local_118,(undefined4 *)local_108);
  local_c8._8_4_ = extraout_XMM0_Dc_00;
  local_c8._0_8_ = uVar1;
  local_c8._12_4_ = extraout_XMM0_Dd_00;
  local_d8 = uVar7;
  uStack_d0 = uVar8;
  uVar1 = FUN_14001e100(&local_d8,(undefined4 *)local_c8);
  local_138._8_4_ = extraout_XMM0_Dc_03;
  local_138._0_8_ = uVar1;
  local_138._12_4_ = extraout_XMM0_Dd_03;
  local_128._8_4_ = extraout_XMM0_Dc_02;
  local_128._0_8_ = uVar2;
  local_128._12_4_ = extraout_XMM0_Dd_02;
  uVar1 = FUN_14001f1e0((ulonglong *)local_138,(ulonglong *)local_128);
  local_148[0] = 0;
  local_148[1] = 0;
  local_158._8_4_ = extraout_XMM0_Dc_04;
  local_158._0_8_ = uVar1;
  local_158._12_4_ = extraout_XMM0_Dd_04;
  uVar9 = FUN_14001f450((ulonglong *)local_158,local_148);
  if ((int)uVar9 != 0) {
    auVar3._8_4_ = extraout_XMM0_Dc;
    auVar3._0_8_ = uVar10;
    auVar3._12_4_ = extraout_XMM0_Dd;
    if ((uVar10 & 1) == 0) {
      uStack_60 = auVar3._8_8_;
      auVar4._8_4_ = extraout_XMM0_Dc_04;
      auVar4._0_8_ = uVar1;
      auVar4._12_4_ = extraout_XMM0_Dd_04;
      uStack_70 = auVar4._8_8_;
      uVar10 = (uVar10 | 1) - ((uStack_70 ^ uStack_60) >> 0x3e);
    }
  }
  return uVar10;
}

