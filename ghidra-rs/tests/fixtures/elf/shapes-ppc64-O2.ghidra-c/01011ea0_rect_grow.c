
void rect_grow(undefined1 (*param_1) [16],undefined4 param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined8 in_vs0;
  int in_vr2_32_0;
  int in_vr2_32_1;
  int in_vr2_32_2;
  int in_vr2_32_3;
  undefined1 auVar6 [16];
  
  auVar6._4_4_ = param_2;
  auVar6._8_8_ = in_vs0;
  auVar6._0_4_ = 0;
  auVar3._0_4_ = in_vr2_32_0;
  auVar3._4_4_ = in_vr2_32_1;
  auVar3._8_4_ = in_vr2_32_2;
  auVar3._12_4_ = in_vr2_32_3;
  xxspltwOp(auVar6,auVar3);
  auVar4._0_4_ = in_vr2_32_0;
  auVar4._4_4_ = in_vr2_32_1;
  auVar4._8_4_ = in_vr2_32_2;
  auVar4._12_4_ = in_vr2_32_3;
  auVar6 = vectorSubtractUnsignedWordModulo(*param_1,auVar4);
  auVar1._4_4_ = param_2;
  auVar1._8_8_ = in_vs0;
  auVar1._0_4_ = 0;
  auVar5._0_4_ = *(int *)*param_1 + in_vr2_32_0;
  auVar5._4_4_ = *(int *)(*param_1 + 4) + in_vr2_32_1;
  auVar5._8_4_ = *(int *)(*param_1 + 8) + in_vr2_32_2;
  auVar5._12_4_ = *(int *)(*param_1 + 0xc) + in_vr2_32_3;
  xxpermdiOp(auVar6,auVar5,auVar1);
  auVar2._4_4_ = param_2;
  auVar2._8_8_ = in_vs0;
  auVar2._0_4_ = 0;
  *param_1 = auVar2;
  return;
}

