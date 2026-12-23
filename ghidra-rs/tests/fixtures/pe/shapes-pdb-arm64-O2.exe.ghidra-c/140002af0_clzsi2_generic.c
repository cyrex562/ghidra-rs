
int clzsi2_generic(int param_1)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  
  uVar1 = (uint)param_1 >> 0x10;
  if (uVar1 != 0) {
    param_1 = uVar1;
  }
  iVar3 = 0x20;
  if (uVar1 != 0) {
    iVar3 = 0x10;
  }
  if ((uint)param_1 >> 8 != 0) {
    iVar3 = iVar3 + -8;
    param_1 = (uint)param_1 >> 8;
  }
  if ((uint)param_1 >> 4 != 0) {
    iVar3 = iVar3 + -4;
    param_1 = (uint)param_1 >> 4;
  }
  if ((uint)param_1 >> 2 != 0) {
    iVar3 = iVar3 + -2;
    param_1 = (uint)param_1 >> 2;
  }
  uVar2 = (uint)param_1 >> 1;
  uVar1 = uVar2;
  if (uVar2 == 0) {
    uVar1 = param_1;
  }
  return (iVar3 - (uint)(uVar2 != 0)) - uVar1;
}

