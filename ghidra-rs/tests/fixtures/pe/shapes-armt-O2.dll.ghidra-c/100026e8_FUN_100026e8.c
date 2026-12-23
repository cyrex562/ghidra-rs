
int FUN_100026e8(uint param_1,uint param_2,uint param_3,uint param_4)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  
  bVar1 = param_3 == 0;
  bVar2 = param_4 == 0;
  uVar12 = 0;
  if (bVar1 && bVar2) {
    uVar12 = param_4;
  }
  else {
    param_2 = param_4;
  }
  uVar9 = 0;
  if (bVar1 && bVar2) {
    uVar9 = param_3;
  }
  iVar8 = 0x40;
  if (bVar1 && bVar2) {
    iVar8 = 0x80;
  }
  else {
    param_1 = param_3;
  }
  bVar2 = param_2 != 0;
  bVar3 = uVar12 != 0;
  bVar1 = uVar9 != 0;
  uVar13 = 0;
  if ((!bVar2 && !bVar3) && !bVar1) {
    uVar13 = uVar12;
  }
  if ((!bVar2 && !bVar3) && !bVar1) {
    uVar12 = uVar9;
  }
  if ((bVar2 || bVar3) || bVar1) {
    param_1 = param_2;
  }
  if ((!bVar2 && !bVar3) && !bVar1) {
    uVar9 = param_2;
  }
  uVar10 = uVar9 >> 0x10 | uVar12 << 0x10;
  uVar6 = uVar12 >> 0x10 | uVar13 << 0x10;
  uVar4 = param_1 >> 0x10 | uVar9 << 0x10;
  if ((bVar2 || bVar3) || bVar1) {
    iVar8 = iVar8 + -0x20;
  }
  bVar1 = uVar13 >> 0x10 != 0;
  if ((uVar4 != 0 || uVar6 != 0) || (uVar10 != 0 || bVar1)) {
    uVar13 = uVar13 >> 0x10;
    uVar9 = uVar10;
    param_1 = uVar4;
    uVar12 = uVar6;
  }
  uVar11 = uVar9 >> 8 | uVar12 << 0x18;
  uVar7 = uVar12 >> 8 | uVar13 << 0x18;
  uVar5 = param_1 >> 8 | uVar9 << 0x18;
  if ((uVar4 != 0 || uVar6 != 0) || (uVar10 != 0 || bVar1)) {
    iVar8 = iVar8 + -0x10;
  }
  bVar1 = uVar13 >> 8 != 0;
  if ((uVar5 != 0 || uVar7 != 0) || (uVar11 != 0 || bVar1)) {
    uVar13 = uVar13 >> 8;
    uVar9 = uVar11;
    param_1 = uVar5;
    uVar12 = uVar7;
  }
  uVar10 = uVar9 >> 4 | uVar12 << 0x1c;
  uVar6 = uVar12 >> 4 | uVar13 << 0x1c;
  uVar4 = param_1 >> 4 | uVar9 << 0x1c;
  if ((uVar5 != 0 || uVar7 != 0) || (uVar11 != 0 || bVar1)) {
    iVar8 = iVar8 + -8;
  }
  bVar1 = uVar13 >> 4 != 0;
  if ((uVar4 != 0 || uVar6 != 0) || (uVar10 != 0 || bVar1)) {
    uVar13 = uVar13 >> 4;
    uVar9 = uVar10;
    param_1 = uVar4;
    uVar12 = uVar6;
  }
  uVar11 = uVar9 >> 2 | uVar12 << 0x1e;
  uVar7 = uVar12 >> 2 | uVar13 << 0x1e;
  uVar5 = param_1 >> 2 | uVar9 << 0x1e;
  if ((uVar4 != 0 || uVar6 != 0) || (uVar10 != 0 || bVar1)) {
    iVar8 = iVar8 + -4;
  }
  if ((uVar5 != 0 || uVar7 != 0) || (uVar11 != 0 || uVar13 >> 2 != 0)) {
    iVar8 = iVar8 + -2;
    uVar13 = uVar13 >> 2;
    uVar12 = uVar7;
    uVar9 = uVar11;
    param_1 = uVar5;
  }
  uVar4 = (uint)((uVar9 & 1) != 0) << 0x1f | param_1 >> 1;
  if ((uVar13 >> 1 != 0 || (uVar9 >> 1 != 0 || (uVar12 & 1) != 0)) ||
      (((uVar13 & 1) != 0 || uVar12 >> 1 != 0) || uVar4 != 0)) {
    iVar8 = iVar8 + -1;
    param_1 = uVar4;
  }
  return iVar8 - param_1;
}

