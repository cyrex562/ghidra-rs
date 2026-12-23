
int __cdecl __clzti2(ulong128 param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  
  iVar5 = 0x40;
  if (param_1._8_4_ == 0 && param_1._12_4_ == 0) {
    iVar5 = 0x80;
    param_1._8_4_ = (uint)param_1;
    param_1._12_4_ = param_1._4_4_;
  }
  if (param_1._12_4_ != 0) {
    iVar5 = iVar5 + -0x20;
    param_1._8_4_ = param_1._12_4_;
  }
  iVar4 = iVar5 + -0x10;
  uVar1 = param_1._8_4_ >> 0x10;
  if (param_1._8_4_ >> 0x10 == 0) {
    iVar4 = iVar5;
    uVar1 = param_1._8_4_;
  }
  iVar5 = iVar4 + -8;
  uVar2 = uVar1 >> 8;
  if (uVar1 >> 8 == 0) {
    iVar5 = iVar4;
    uVar2 = uVar1;
  }
  iVar4 = iVar5 + -4;
  uVar1 = uVar2 >> 4;
  if (uVar2 >> 4 == 0) {
    iVar4 = iVar5;
    uVar1 = uVar2;
  }
  iVar5 = iVar4 + -2;
  uVar2 = uVar1 >> 2;
  if (uVar1 >> 2 == 0) {
    iVar5 = iVar4;
    uVar2 = uVar1;
  }
  uVar1 = uVar2 >> 1;
  uVar3 = uVar1;
  if (uVar1 == 0) {
    uVar3 = uVar2;
  }
  return (iVar5 - (uint)(uVar1 != 0)) - uVar3;
}

