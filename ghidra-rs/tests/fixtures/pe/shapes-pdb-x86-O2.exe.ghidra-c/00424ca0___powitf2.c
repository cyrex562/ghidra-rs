
float16 * __cdecl __powitf2(float16 *__return_storage_ptr__,float16 param_1,int param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  uint uVar7;
  uint uVar8;
  undefined4 uVar9;
  uint uVar10;
  uint uVar11;
  undefined4 in_stack_00000020;
  uint in_stack_00000024;
  ulonglong in_stack_ffffff68;
  uint local_50;
  uint local_4c;
  uint local_48;
  undefined4 local_44;
  uint local_40;
  uint local_3c;
  uint local_38;
  undefined4 local_34;
  uint local_30;
  uint local_2c;
  int local_28;
  undefined4 local_24;
  
  uVar10 = -(in_stack_00000024 & 1);
  uVar9 = 0x3fff0000;
  if ((in_stack_00000024 & 1) != 0) {
    uVar9 = in_stack_00000020;
  }
  uVar7 = uVar10 & param_2;
  uVar8 = uVar10 & param_1._12_4_;
  uVar10 = uVar10 & param_1._8_4_;
  uVar11 = in_stack_00000024;
  while (2 < uVar11 + 1) {
    uVar11 = (int)uVar11 / 2;
    auVar1._8_4_ = param_1._8_4_;
    auVar1._0_8_ = in_stack_ffffff68;
    auVar1._12_4_ = param_1._12_4_;
    auVar4._4_4_ = in_stack_00000020;
    auVar4._0_4_ = param_2;
    auVar4._8_4_ = param_1._8_4_;
    auVar4._12_4_ = param_1._12_4_;
    __multf3((float16 *)&local_30,(float16)auVar1,(float16)auVar4);
    in_stack_00000020 = local_24;
    param_2 = local_28;
    param_1._12_4_ = local_2c;
    param_1._8_4_ = local_30;
    auVar2._8_4_ = uVar10;
    auVar2._0_8_ = in_stack_ffffff68;
    auVar2._12_4_ = uVar8;
    auVar5._4_4_ = uVar9;
    auVar5._0_4_ = uVar7;
    auVar5._8_4_ = local_30;
    auVar5._12_4_ = local_2c;
    __multf3((float16 *)&local_40,(float16)auVar2,(float16)auVar5);
    if ((uVar11 & 1) != 0) {
      uVar7 = local_38;
      uVar8 = local_3c;
      uVar10 = local_40;
      uVar9 = local_34;
    }
  }
  if ((int)in_stack_00000024 < 0) {
    auVar3._8_8_ = 0;
    auVar3._0_8_ = in_stack_ffffff68;
    auVar6._8_4_ = uVar10;
    auVar6._0_8_ = 0x3fff000000000000;
    auVar6._12_4_ = uVar8;
    __divtf3((float16 *)&local_50,(float16)auVar3,(float16)auVar6);
  }
  else {
    local_44 = uVar9;
    local_48 = uVar7;
    local_50 = uVar10;
    local_4c = uVar8;
  }
  *(uint *)__return_storage_ptr__ = local_50;
  *(uint *)((int)__return_storage_ptr__ + 4) = local_4c;
  *(uint *)((int)__return_storage_ptr__ + 8) = local_48;
  *(undefined4 *)((int)__return_storage_ptr__ + 0xc) = local_44;
  return __return_storage_ptr__;
}

