
int FUN_180002d3c(ulonglong param_1,ulonglong param_2)

{
  int iVar1;
  ulonglong uVar2;
  bool bVar3;
  int iVar4;
  
  if (param_2 != 0) {
    param_1 = param_2;
  }
  iVar1 = 0x80;
  if (param_2 != 0) {
    iVar1 = 0x40;
  }
  if (param_1 >> 0x20 != 0) {
    iVar1 = iVar1 + -0x20;
    param_1 = param_1 >> 0x20;
  }
  if (param_1 >> 0x10 != 0) {
    iVar1 = iVar1 + -0x10;
    param_1 = param_1 >> 0x10;
  }
  if (param_1 >> 8 != 0) {
    iVar1 = iVar1 + -8;
    param_1 = param_1 >> 8;
  }
  if (param_1 >> 4 != 0) {
    iVar1 = iVar1 + -4;
    param_1 = param_1 >> 4;
  }
  uVar2 = param_1 >> 2;
  if (uVar2 != 0) {
    param_1 = uVar2;
  }
  if (uVar2 != 0) {
    iVar1 = iVar1 + -2;
  }
  bVar3 = param_1 >> 1 != 0;
  iVar4 = (int)(param_1 >> 1);
  if (!bVar3) {
    iVar4 = (int)param_1;
  }
  return (iVar1 - (uint)bVar3) - iVar4;
}

