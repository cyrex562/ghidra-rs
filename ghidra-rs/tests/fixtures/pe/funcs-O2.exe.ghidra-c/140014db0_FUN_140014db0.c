
undefined1 (*) [10]
FUN_140014db0(undefined1 (*param_1) [10],undefined1 (*param_2) [10],undefined1 (*param_3) [10],
             undefined1 (*param_4) [10])

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong uVar4;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 extraout_XMM0_Dc_01;
  undefined4 extraout_XMM0_Dc_02;
  undefined4 extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined4 extraout_XMM0_Dd_01;
  undefined4 extraout_XMM0_Dd_02;
  undefined1 local_d8 [16];
  undefined1 local_c8 [16];
  undefined1 local_b8 [16];
  undefined1 local_a8 [10];
  undefined1 local_98 [16];
  undefined1 local_80 [10];
  undefined1 local_74 [10];
  undefined1 local_68 [10];
  undefined1 local_58 [10];
  undefined1 local_48 [5] [10];
  
  local_68 = *param_2;
  local_74 = *param_3;
  local_80 = *param_4;
  lVar1 = FUN_1400265f0((longlong *)local_68);
  local_58 = local_74;
  lVar2 = FUN_1400265f0((longlong *)local_58);
  local_48[0] = local_80;
  lVar3 = FUN_1400265f0((longlong *)local_48);
  local_c8._8_4_ = extraout_XMM0_Dc_00;
  local_c8._0_8_ = lVar2;
  local_c8._12_4_ = extraout_XMM0_Dd_00;
  local_d8._8_4_ = extraout_XMM0_Dc;
  local_d8._0_8_ = lVar1;
  local_d8._12_4_ = extraout_XMM0_Dd;
  local_b8._8_4_ = extraout_XMM0_Dc_01;
  local_b8._0_8_ = lVar3;
  local_b8._12_4_ = extraout_XMM0_Dd_01;
  uVar4 = FUN_140014090((ulonglong *)local_d8,(ulonglong *)local_c8,(ulonglong *)local_b8);
  local_98._8_4_ = extraout_XMM0_Dc_02;
  local_98._0_8_ = uVar4;
  local_98._12_4_ = extraout_XMM0_Dd_02;
  FUN_1400259c0((ulonglong *)local_a8,(ulonglong *)local_98);
  *param_1 = local_a8;
  return param_1;
}

