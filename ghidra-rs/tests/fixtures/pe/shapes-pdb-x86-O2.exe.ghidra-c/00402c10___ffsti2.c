
int __cdecl __ffsti2(ulong128 param_1)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  
  if (((uint)param_1 == 0 && param_1._8_4_ == 0) && (param_1._4_4_ == 0 && param_1._12_4_ == 0)) {
    iVar8 = 0;
  }
  else {
    bVar1 = (uint)param_1 == 0;
    bVar2 = param_1._4_4_ == 0;
    uVar7 = param_1._8_4_;
    if (bVar1 && bVar2) {
      uVar7 = 0;
      param_1._0_4_ = param_1._8_4_;
      param_1._4_4_ = param_1._12_4_;
    }
    iVar8 = 1;
    if (bVar1 && bVar2) {
      iVar8 = 0x41;
    }
    if ((uint)param_1 == 0) {
      iVar8 = iVar8 + 0x20;
      param_1._0_4_ = param_1._4_4_;
      param_1._4_4_ = uVar7;
    }
    else {
    }
    iVar6 = iVar8 + 0x10;
    uVar7 = param_1._4_4_ >> 0x10;
    uVar4 = param_1._4_4_ << 0x10 | (uint)param_1 >> 0x10;
    if ((short)(uint)param_1 != 0) {
      iVar6 = iVar8;
      uVar7 = param_1._4_4_;
      uVar4 = (uint)param_1;
    }
    uVar5 = uVar7 << 0x18 | uVar4 >> 8;
    iVar8 = iVar6 + 8;
    uVar3 = uVar7 >> 8;
    if ((char)uVar4 != '\0') {
      uVar5 = uVar4;
      iVar8 = iVar6;
      uVar3 = uVar7;
    }
    iVar6 = iVar8 + 4;
    uVar7 = uVar3 << 0x1c | uVar5 >> 4;
    uVar4 = uVar3 >> 4;
    if ((uVar5 & 0xf) != 0) {
      iVar6 = iVar8;
      uVar7 = uVar5;
      uVar4 = uVar3;
    }
    iVar8 = iVar6 + 2;
    uVar4 = uVar4 << 0x1e | uVar7 >> 2;
    if ((uVar7 & 3) != 0) {
      iVar8 = iVar6;
      uVar4 = uVar7;
    }
    iVar8 = ((iVar8 + (~uVar4 & 1)) - (uint)((uVar4 >> (~uVar4 & 1) & 1) != 0)) + 1;
  }
  return iVar8;
}

