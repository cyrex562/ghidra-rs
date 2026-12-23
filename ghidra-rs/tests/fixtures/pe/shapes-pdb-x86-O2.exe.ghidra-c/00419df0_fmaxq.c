
float16 * __cdecl fmaxq(float16 *__return_storage_ptr__,float16 param_1,float16 param_2)

{
  undefined1 auVar1 [16];
  undefined8 uVar2;
  undefined1 auVar3 [16];
  undefined8 uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  int iVar9;
  compiler_rt_comparef_Order cVar10;
  bool bVar11;
  undefined4 in_stack_0000002c;
  uint in_stack_00000030;
  
  uVar2 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  auVar1._8_4_ = param_2._0_4_;
  auVar1._0_8_ = uVar2;
  auVar1._12_4_ = param_2._4_4_;
  auVar6._8_4_ = param_2._0_4_;
  auVar6._0_8_ = uVar2;
  auVar6._12_4_ = param_2._4_4_;
  iVar9 = __unordtf2((float16)auVar1,(float16)auVar6);
  if (iVar9 == 0) {
    uVar4 = SUB168((undefined1  [16])param_2 >> 0x40,0);
    auVar3._8_4_ = in_stack_0000002c;
    auVar3._0_8_ = uVar4;
    auVar3._12_4_ = in_stack_00000030;
    auVar7._8_4_ = in_stack_0000002c;
    auVar7._0_8_ = uVar4;
    auVar7._12_4_ = in_stack_00000030;
    iVar9 = __unordtf2((float16)auVar3,(float16)auVar7);
    if (iVar9 == 0) {
      if ((int)(in_stack_00000030 ^ param_2._4_4_) < 0) {
        bVar11 = (int)param_2._4_4_ < 0;
        if (!bVar11) {
          in_stack_00000030 = param_2._4_4_;
        }
      }
      else {
        auVar5._8_4_ = param_2._0_4_;
        auVar5._0_8_ = uVar2;
        auVar5._12_4_ = param_2._4_4_;
        auVar8._8_4_ = in_stack_0000002c;
        auVar8._0_8_ = uVar4;
        auVar8._12_4_ = in_stack_00000030;
        cVar10 = __cmptf2((float16)auVar5,(float16)auVar8);
        bVar11 = (int)cVar10 < 0;
        if (!bVar11) {
          in_stack_00000030 = param_2._4_4_;
        }
      }
      if (!bVar11) {
        in_stack_0000002c = param_2._0_4_;
        param_2._8_4_ = param_1._8_4_;
        param_2._12_4_ = param_1._12_4_;
      }
    }
    else {
      in_stack_0000002c = param_2._0_4_;
      param_2._8_4_ = param_1._8_4_;
      param_2._12_4_ = param_1._12_4_;
      in_stack_00000030 = param_2._4_4_;
    }
  }
  *(undefined4 *)__return_storage_ptr__ = param_2._8_4_;
  *(undefined4 *)((int)__return_storage_ptr__ + 4) = param_2._12_4_;
  *(undefined4 *)((int)__return_storage_ptr__ + 8) = in_stack_0000002c;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = in_stack_00000030;
  return __return_storage_ptr__;
}

