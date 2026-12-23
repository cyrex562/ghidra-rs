
float10 * __cdecl __truncx(float10 *__return_storage_ptr__,float10 param_1)

{
  uint uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  float10 *pfVar6;
  uint uVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  undefined4 in_stack_00000008;
  undefined2 in_stack_ffffff2e;
  undefined2 in_stack_ffffff30;
  undefined2 uVar11;
  undefined2 uVar12;
  uint local_80;
  uint local_7c;
  uint local_78;
  uint local_74;
  unkbyte10 local_6c;
  uint local_60 [4];
  undefined1 local_50 [16];
  undefined4 local_40;
  undefined4 uStack_3c;
  undefined4 uStack_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  undefined4 uStack_28;
  undefined4 uStack_24;
  
  local_6c = CONCAT28(param_1._0_2_,CONCAT44(in_stack_00000008,__return_storage_ptr__));
  __extendxftf2((float16 *)&local_80,
                (float10)CONCAT28(in_stack_ffffff30,
                                  CONCAT26(in_stack_ffffff2e,
                                           CONCAT24(param_1._0_2_,in_stack_00000008))));
  pfVar6 = (float10 *)(local_74 >> 0x10 & 0x7fff);
  if (pfVar6 < (float10 *)0x406f) {
    local_50 = (undefined1  [16])0x0;
    local_60[0] = 0xffffffff;
    local_60[1] = 0xffffffff;
    local_60[2] = 0xffffffff;
    local_60[3] = 0xffffffff;
    bVar8 = 1;
    if ((float10 *)0x3ffe < pfVar6) {
      bVar8 = (char)pfVar6 + 0x11;
    }
    uVar9 = (uint)(bVar8 >> 3 & 0xc);
    uVar1 = *(uint *)((int)local_60 + uVar9 + 4);
    uVar2 = *(uint *)((int)local_60 + uVar9 + 8);
    uVar10 = *(uint *)((int)local_60 + uVar9 + 0xc);
    uVar7 = uVar2 >> (bVar8 & 0x1f) | uVar10 << 0x20 - (bVar8 & 0x1f);
    uVar10 = uVar10 >> (bVar8 & 0x1f);
    uVar9 = *(uint *)((int)local_60 + uVar9) >> (bVar8 & 0x1f) | uVar1 << 0x20 - (bVar8 & 0x1f);
    pfVar6 = (float10 *)(uVar7 & local_78);
    if (((uVar10 & local_74) != 0 ||
        ((uVar1 >> (bVar8 & 0x1f) | uVar2 << 0x20 - (bVar8 & 0x1f)) & local_7c) != 0) ||
        ((uVar9 & local_80) != 0 || pfVar6 != (float10 *)0x0)) {
      uVar11 = (undefined2)local_80;
      uVar12 = (undefined2)(local_80 >> 0x10);
      auVar3._4_2_ = param_1._0_2_;
      auVar3._0_4_ = in_stack_00000008;
      auVar3._6_2_ = in_stack_ffffff2e;
      auVar3._8_2_ = uVar11;
      auVar3._10_2_ = uVar12;
      auVar3._12_4_ = local_7c;
      auVar5._4_4_ = local_74;
      auVar5._0_4_ = local_78;
      auVar5._8_8_ = 0;
      __addtf3((float16 *)&local_40,(float16)auVar3,(float16)auVar5);
      local_30 = local_40;
      uStack_2c = uStack_3c;
      uStack_28 = uStack_38;
      uStack_24 = uStack_34;
      local_74 = ~uVar10 & local_74;
      auVar4._4_2_ = (short)local_74;
      auVar4._0_4_ = ~uVar7 & local_78;
      auVar4._6_2_ = (short)(local_74 >> 0x10);
      auVar4._8_2_ = uVar11;
      auVar4._10_2_ = uVar12;
      auVar4._12_4_ = local_7c;
      pfVar6 = __trunctfxf2((float10 *)(~uVar9 & local_80),(float16)auVar4);
    }
  }
  return pfVar6;
}

