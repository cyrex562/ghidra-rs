
int FUN_0040263e(uint param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  bool bVar3;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  if (param_1 == 0) {
    uVar1 = 0;
  }
  else {
    uVar1 = param_2;
    param_2 = param_1;
  }
  iVar2 = 1;
  if (param_1 == 0) {
    iVar2 = 0x21;
  }
  bVar3 = (param_2 & 0xffff) == 0;
  if (bVar3) {
    param_2 = param_2 >> 0x10 | uVar1 << 0x10;
    uVar1 = uVar1 >> 0x10;
  }
  if (bVar3) {
    iVar2 = iVar2 + 0x10;
  }
  bVar3 = (param_2 & 0xff) == 0;
  if (bVar3) {
    param_2 = param_2 >> 8 | uVar1 << 0x18;
    uVar1 = uVar1 >> 8;
  }
  if (bVar3) {
    iVar2 = iVar2 + 8;
  }
  bVar3 = (param_2 & 0xf) == 0;
  if (bVar3) {
    param_2 = param_2 >> 4 | uVar1 << 0x1c;
    uVar1 = uVar1 >> 4;
  }
  if (bVar3) {
    iVar2 = iVar2 + 4;
  }
  bVar3 = (param_2 & 3) == 0;
  if (bVar3) {
    param_2 = param_2 >> 2 | uVar1 << 0x1e;
  }
  if (bVar3) {
    iVar2 = iVar2 + 2;
  }
  return (((~param_2 & 1) + iVar2) - (param_2 >> (~param_2 & 1) & 1)) + 1;
}

