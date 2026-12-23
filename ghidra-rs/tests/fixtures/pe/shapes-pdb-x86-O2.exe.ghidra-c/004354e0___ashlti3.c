
undefined1 __cdecl __ashlti3(ulong128 *param_1,ulong128 param_2,int param_3)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint in_stack_00000008;
  
  bVar2 = SUB161((undefined1  [16])param_2 >> 0x60,0);
  if ((int)param_2._12_4_ < 0x40) {
    if (param_2._12_4_ != 0) {
      uVar4 = param_2._4_4_ << (bVar2 & 0x1f);
      uVar7 = in_stack_00000008 << (bVar2 & 0x1f);
      uVar5 = uVar4;
      uVar6 = param_2._8_4_ << (bVar2 & 0x1f) | param_2._4_4_ >> 0x20 - (bVar2 & 0x1f);
      uVar8 = uVar7;
      uVar1 = (uint)param_2 << (bVar2 & 0x1f) | in_stack_00000008 >> 0x20 - (bVar2 & 0x1f);
      if ((param_2._12_4_ & 0x20) != 0) {
        uVar8 = 0;
        uVar5 = 0;
        uVar6 = uVar4;
        uVar1 = uVar7;
      }
      bVar2 = -bVar2;
      uVar3 = (uint)param_2 >> (bVar2 & 0x1f);
      uVar7 = uVar3;
      uVar4 = in_stack_00000008 >> (bVar2 & 0x1f) | (uint)param_2 << 0x20 - (bVar2 & 0x1f);
      if ((bVar2 & 0x20) != 0) {
        uVar7 = 0;
        uVar4 = uVar3;
      }
      param_2._8_4_ = uVar7 | uVar6;
      param_2._4_4_ = uVar4 | uVar5;
      param_2._0_4_ = uVar1;
      in_stack_00000008 = uVar8;
    }
  }
  else {
    uVar6 = in_stack_00000008 << (bVar2 & 0x1f);
    param_2._4_4_ = uVar6;
    param_2._8_4_ = (uint)param_2 << (bVar2 & 0x1f) | in_stack_00000008 >> 0x20 - (bVar2 & 0x1f);
    if ((param_2._12_4_ & 0x20) != 0) {
      param_2._4_4_ = 0;
      param_2._8_4_ = uVar6;
    }
    param_2._0_4_ = 0;
    in_stack_00000008 = 0;
  }
  *(uint *)param_1 = in_stack_00000008;
  *(uint *)((int)param_1 + 4) = (uint)param_2;
  *(uint *)((int)param_1 + 8) = param_2._4_4_;
  *(uint *)((int)param_1 + 0xc) = param_2._8_4_;
  return (char)param_1;
}

