
int FUN_140002af0(ulonglong param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  int iVar5;
  
  bVar4 = (param_1 & 0xffff0000) != 0;
  uVar1 = (uint)param_1;
  if (bVar4) {
    uVar1 = (uint)(param_1 >> 0x10) & 0xffff;
  }
  iVar5 = 0x20;
  if (bVar4) {
    iVar5 = 0x10;
  }
  if (uVar1 >> 8 != 0) {
    iVar5 = iVar5 + -8;
    uVar1 = uVar1 >> 8;
  }
  if (uVar1 >> 4 != 0) {
    iVar5 = iVar5 + -4;
    uVar1 = uVar1 >> 4;
  }
  if (uVar1 >> 2 != 0) {
    iVar5 = iVar5 + -2;
    uVar1 = uVar1 >> 2;
  }
  uVar3 = uVar1 >> 1;
  uVar2 = uVar3;
  if (uVar3 == 0) {
    uVar2 = uVar1;
  }
  return (iVar5 - (uint)(uVar3 != 0)) - uVar2;
}

