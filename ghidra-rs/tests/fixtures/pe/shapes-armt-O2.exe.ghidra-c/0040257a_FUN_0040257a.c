
int FUN_0040257a(uint param_1,uint param_2,uint param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  bool bVar5;
  
  if ((param_2 == 0 && param_4 == 0) && (param_1 == 0 && param_3 == 0)) {
    return 0;
  }
  uVar3 = param_2;
  uVar1 = param_3;
  if (param_1 == 0 && param_2 == 0) {
    uVar3 = param_4;
    uVar1 = 0;
  }
  iVar4 = 1;
  if (param_1 == 0 && param_2 == 0) {
    iVar4 = 0x41;
    param_1 = param_3;
  }
  if (param_1 != 0) {
    uVar2 = param_1;
  }
  else {
    iVar4 = iVar4 + 0x20;
    uVar2 = uVar3;
  }
  if (param_1 == 0) {
    uVar3 = uVar1;
  }
  bVar5 = (uVar2 & 0xffff) == 0;
  if (bVar5) {
    iVar4 = iVar4 + 0x10;
    uVar2 = uVar2 >> 0x10 | uVar3 << 0x10;
  }
  if (bVar5) {
    uVar3 = uVar3 >> 0x10;
  }
  bVar5 = (uVar2 & 0xff) == 0;
  if (bVar5) {
    iVar4 = iVar4 + 8;
  }
  if (bVar5) {
    uVar2 = uVar2 >> 8 | uVar3 << 0x18;
  }
  if (bVar5) {
    uVar3 = uVar3 >> 8;
  }
  bVar5 = (uVar2 & 0xf) == 0;
  if (bVar5) {
    iVar4 = iVar4 + 4;
    uVar2 = uVar2 >> 4 | uVar3 << 0x1c;
  }
  if (bVar5) {
    uVar3 = uVar3 >> 4;
  }
  bVar5 = (uVar2 & 3) == 0;
  if (bVar5) {
    iVar4 = iVar4 + 2;
  }
  if (bVar5) {
    uVar2 = uVar2 >> 2 | uVar3 << 0x1e;
  }
  return (((~uVar2 & 1) + iVar4) - (uVar2 >> (~uVar2 & 1) & 1)) + 1;
}

