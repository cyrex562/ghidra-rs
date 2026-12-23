
float16 * __cdecl truncq(float16 *__return_storage_ptr__,float16 param_1)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  uint uVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint in_stack_0000001c;
  uint in_stack_00000020;
  undefined8 in_stack_ffffff58;
  uint local_60 [4];
  undefined1 local_50 [16];
  float16 local_40 [3];
  
  uVar5 = in_stack_00000020 >> 0x10 & 0x7fff;
  if (uVar5 < 0x406f) {
    local_50 = (undefined1  [16])0x0;
    local_60[0] = 0xffffffff;
    local_60[1] = 0xffffffff;
    local_60[2] = 0xffffffff;
    local_60[3] = 0xffffffff;
    bVar4 = 1;
    if (0x3ffe < uVar5) {
      bVar4 = (char)uVar5 + 0x11;
    }
    uVar7 = (uint)(bVar4 >> 3 & 0xc);
    uVar5 = *(uint *)((int)local_60 + uVar7 + 4);
    uVar6 = *(uint *)((int)local_60 + uVar7 + 8);
    uVar3 = uVar5 >> (bVar4 & 0x1f) | uVar6 << 0x20 - (bVar4 & 0x1f);
    uVar8 = *(uint *)((int)local_60 + uVar7 + 0xc);
    uVar6 = uVar6 >> (bVar4 & 0x1f) | uVar8 << 0x20 - (bVar4 & 0x1f);
    uVar8 = uVar8 >> (bVar4 & 0x1f);
    uVar5 = *(uint *)((int)local_60 + uVar7) >> (bVar4 & 0x1f) | uVar5 << 0x20 - (bVar4 & 0x1f);
    if (!(((uVar8 & in_stack_00000020) == 0 && (uVar3 & param_1._12_4_) == 0) &&
         ((uVar5 & param_1._8_4_) == 0 && (uVar6 & in_stack_0000001c) == 0))) {
      auVar1._8_4_ = param_1._8_4_;
      auVar1._0_8_ = in_stack_ffffff58;
      auVar1._12_4_ = param_1._12_4_;
      auVar2._4_4_ = in_stack_00000020;
      auVar2._0_4_ = in_stack_0000001c;
      auVar2._8_8_ = 0;
      __addtf3(local_40,(float16)auVar1,(float16)auVar2);
      in_stack_00000020 = in_stack_00000020 & ~uVar8;
      param_1._12_4_ = param_1._12_4_ & ~uVar3;
      param_1._8_4_ = param_1._8_4_ & ~uVar5;
      in_stack_0000001c = in_stack_0000001c & ~uVar6;
    }
  }
  *(uint *)__return_storage_ptr__ = param_1._8_4_;
  *(uint *)((int)__return_storage_ptr__ + 4) = param_1._12_4_;
  *(uint *)((int)__return_storage_ptr__ + 8) = in_stack_0000001c;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = in_stack_00000020;
  return __return_storage_ptr__;
}

