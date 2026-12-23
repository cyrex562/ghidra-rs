
int FUN_0040252c(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  
  uVar2 = param_1 >> 0x10;
  iVar4 = 0x10;
  uVar3 = uVar2;
  if (uVar2 == 0) {
    uVar3 = param_1;
  }
  uVar1 = uVar3 >> 8;
  if (uVar2 == 0) {
    iVar4 = 0x20;
  }
  if (uVar1 != 0) {
    uVar3 = uVar1;
  }
  uVar2 = uVar3 >> 4;
  if (uVar1 != 0) {
    iVar4 = iVar4 + -8;
  }
  if (uVar2 != 0) {
    uVar3 = uVar2;
  }
  if (uVar2 != 0) {
    iVar4 = iVar4 + -4;
  }
  if (uVar3 >> 2 != 0) {
    iVar4 = iVar4 + -2;
    uVar3 = uVar3 >> 2;
  }
  if (uVar3 >> 1 != 0) {
    uVar3 = uVar3 >> 1;
    iVar4 = iVar4 + -1;
  }
  return iVar4 - uVar3;
}

