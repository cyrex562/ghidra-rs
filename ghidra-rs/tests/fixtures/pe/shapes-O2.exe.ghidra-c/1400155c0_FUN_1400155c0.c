
void FUN_1400155c0(ulonglong *param_1,ulonglong *param_2,int param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined8 uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dc_01;
  undefined4 extraout_XMM0_Dc_02;
  undefined4 extraout_XMM0_Dc_03;
  undefined4 extraout_XMM0_Dc_04;
  uint extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined4 extraout_XMM0_Dd_01;
  undefined4 extraout_XMM0_Dd_02;
  undefined4 extraout_XMM0_Dd_03;
  uint extraout_XMM0_Dd_04;
  undefined1 local_178 [16];
  ulonglong local_168 [2];
  undefined1 local_158 [16];
  undefined1 local_148 [16];
  ulonglong local_138;
  ulonglong uStack_130;
  undefined1 local_128 [16];
  undefined1 local_118 [16];
  undefined1 local_108 [16];
  ulonglong local_f8;
  ulonglong uStack_f0;
  undefined1 local_e8 [16];
  undefined1 local_d8 [16];
  ulonglong local_c8;
  ulonglong uStack_c0;
  ulonglong local_b8;
  ulonglong uStack_b0;
  ulonglong local_a8;
  ulonglong uStack_a0;
  undefined1 local_98 [16];
  ulonglong local_88;
  longlong lStack_80;
  undefined1 local_78 [16];
  ulonglong local_68;
  longlong lStack_60;
  
  uVar2 = *param_1;
  uVar3 = param_1[1];
  uVar4 = *param_2;
  uVar5 = param_2[1];
  local_b8 = uVar2;
  uStack_b0 = uVar3;
  local_a8 = uVar4;
  uStack_a0 = uVar5;
  uVar1 = FUN_14001fcf0(&local_b8,&local_a8);
  local_d8._8_4_ = extraout_XMM0_Dc;
  local_d8._0_8_ = uVar1;
  local_d8._12_4_ = extraout_XMM0_Dd;
  local_c8 = uVar2;
  uStack_c0 = uVar3;
  uVar7 = FUN_14001ec10((ulonglong *)local_d8,(undefined4 *)&local_c8);
  local_118._8_4_ = extraout_XMM0_Dc;
  local_118._0_8_ = uVar1;
  local_118._12_4_ = extraout_XMM0_Dd;
  local_108._8_4_ = extraout_XMM0_Dc_00;
  local_108._0_8_ = uVar7;
  local_108._12_4_ = extraout_XMM0_Dd_00;
  uVar8 = FUN_14001ec10((ulonglong *)local_118,(undefined4 *)local_108);
  local_128._8_4_ = extraout_XMM0_Dc_01;
  local_128._0_8_ = uVar8;
  local_128._12_4_ = extraout_XMM0_Dd_01;
  local_138 = uVar2;
  uStack_130 = uVar3;
  uVar8 = FUN_14001ec10(&local_138,(undefined4 *)local_128);
  local_e8._8_4_ = extraout_XMM0_Dc_00;
  local_e8._0_8_ = uVar7;
  local_e8._12_4_ = extraout_XMM0_Dd_00;
  local_f8 = uVar4;
  uStack_f0 = uVar5;
  uVar7 = FUN_14001ec10(&local_f8,(undefined4 *)local_e8);
  local_158._8_4_ = extraout_XMM0_Dc_03;
  local_158._0_8_ = uVar7;
  local_158._12_4_ = extraout_XMM0_Dd_03;
  local_148._8_4_ = extraout_XMM0_Dc_02;
  local_148._0_8_ = uVar8;
  local_148._12_4_ = extraout_XMM0_Dd_02;
  uVar7 = FUN_14001fcf0((ulonglong *)local_158,(ulonglong *)local_148);
  local_168[0] = 0;
  local_168[1] = 0;
  local_178._8_4_ = extraout_XMM0_Dc_04;
  local_178._0_8_ = uVar7;
  local_178._12_4_ = extraout_XMM0_Dd_04;
  uVar6 = FUN_14001ff60((ulonglong *)local_178,local_168);
  local_88 = uVar1;
  lStack_80 = CONCAT44(extraout_XMM0_Dd,extraout_XMM0_Dc);
  if ((int)uVar6 != 0) {
    local_78._8_4_ = extraout_XMM0_Dc;
    local_78._0_8_ = uVar1;
    local_78._12_4_ = extraout_XMM0_Dd;
    lStack_80 = CONCAT44(extraout_XMM0_Dd,extraout_XMM0_Dc);
    if (((uVar1 & 1) == 0) != ((extraout_XMM0_Dd >> 0x10 & 0x7fff) + param_3 != 0)) {
      local_98._8_4_ = extraout_XMM0_Dc_04;
      local_98._0_8_ = uVar7;
      local_98._12_4_ = extraout_XMM0_Dd_04;
      uVar8 = (ulonglong)((extraout_XMM0_Dd_04 ^ extraout_XMM0_Dd) >> 0x1e & 0xfffffffe);
      uVar7 = uVar1 - uVar8;
      local_68 = uVar7 + 1;
      lStack_60 = (local_78._8_8_ - (ulonglong)(uVar1 < uVar8)) +
                  (ulonglong)(0xfffffffffffffffe < uVar7);
      local_88 = local_68;
      lStack_80 = lStack_60;
    }
  }
  FUN_14000b8d0(&local_88,param_3);
  return;
}

