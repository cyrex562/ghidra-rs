
int FUN_1000282a(uint param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  
  if (param_2 != 0) {
    param_1 = param_2;
  }
  uVar1 = param_1 >> 0x10;
  iVar2 = 0x20;
  if (param_2 == 0) {
    iVar2 = 0x40;
  }
  if (uVar1 != 0) {
    param_1 = uVar1;
  }
  uVar3 = param_1 >> 8;
  if (uVar1 != 0) {
    iVar2 = iVar2 + -0x10;
  }
  if (uVar3 != 0) {
    param_1 = uVar3;
  }
  uVar1 = param_1 >> 4;
  if (uVar3 != 0) {
    iVar2 = iVar2 + -8;
  }
  if (uVar1 != 0) {
    param_1 = uVar1;
  }
  if (uVar1 != 0) {
    iVar2 = iVar2 + -4;
  }
  if (param_1 >> 2 != 0) {
    iVar2 = iVar2 + -2;
    param_1 = param_1 >> 2;
  }
  if (param_1 >> 1 != 0) {
    iVar2 = iVar2 + -1;
    param_1 = param_1 >> 1;
  }
  return iVar2 - param_1;
}

