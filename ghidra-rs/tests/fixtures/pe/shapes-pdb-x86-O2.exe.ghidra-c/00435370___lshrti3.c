
undefined1 __cdecl __lshrti3(ulong128 *param_1,ulong128 param_2,int param_3)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint in_stack_00000008;
  
  bVar3 = SUB161((undefined1  [16])param_2 >> 0x60,0);
  if ((int)param_2._12_4_ < 0x40) {
    if (param_2._12_4_ != 0) {
      uVar1 = param_2._8_4_ << 0x20 - (bVar3 & 0x1f);
      uVar5 = param_2._8_4_ >> (bVar3 & 0x1f);
      bVar4 = -bVar3;
      uVar7 = param_2._4_4_ << (bVar4 & 0x1f);
      uVar8 = uVar7;
      uVar6 = param_2._8_4_ << (bVar4 & 0x1f) | param_2._4_4_ >> 0x20 - (bVar4 & 0x1f);
      if ((bVar4 & 0x20) != 0) {
        uVar8 = 0;
        uVar6 = uVar7;
      }
      uVar2 = (uint)param_2 >> (bVar3 & 0x1f);
      uVar7 = uVar2;
      param_2._8_4_ = uVar5;
      param_2._4_4_ = param_2._4_4_ >> (bVar3 & 0x1f) | uVar1;
      uVar1 = in_stack_00000008 >> (bVar3 & 0x1f) | (uint)param_2 << 0x20 - (bVar3 & 0x1f);
      if ((param_2._12_4_ & 0x20) != 0) {
        param_2._8_4_ = 0;
        uVar7 = 0;
        param_2._4_4_ = uVar5;
        uVar1 = uVar2;
      }
      in_stack_00000008 = uVar8 | uVar1;
      param_2._0_4_ = uVar6 | uVar7;
    }
  }
  else {
    uVar1 = param_2._4_4_ >> (bVar3 & 0x1f);
    uVar6 = param_2._8_4_ >> (bVar3 & 0x1f);
    param_2._4_4_ = 0;
    param_2._0_4_ = uVar6;
    in_stack_00000008 = uVar1 | param_2._8_4_ << 0x20 - (bVar3 & 0x1f);
    if ((param_2._12_4_ & 0x20) != 0) {
      param_2._0_4_ = 0;
      in_stack_00000008 = uVar6;
    }
    param_2._8_4_ = 0;
  }
  *(uint *)param_1 = in_stack_00000008;
  *(uint *)((int)param_1 + 4) = (uint)param_2;
  *(uint *)((int)param_1 + 8) = param_2._4_4_;
  *(uint *)((int)param_1 + 0xc) = param_2._8_4_;
  return (char)param_1;
}

