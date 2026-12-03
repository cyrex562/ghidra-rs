
i32 __clzti2(i128 a)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  
  uVar8 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar6 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar5 = SUB164((undefined1  [16])a >> 0x20,0);
                    /* Unresolved local var: u128 x@[???]
                       Unresolved local var: i128 n@[???]
                       Unresolved local var: u128 y@[???] */
  bVar1 = uVar8 == 0;
  if (uVar6 == 0 && bVar1) {
    uVar10 = uVar6;
  }
  else {
    uVar10 = 0;
    uVar5 = uVar8;
    uVar8 = 0;
  }
  iVar9 = 0x40;
  if (uVar6 == 0 && bVar1) {
    iVar9 = 0x80;
    uVar6 = (uint)a;
  }
  bVar2 = uVar5 != 0;
  bVar3 = uVar8 != 0;
  bVar1 = uVar10 != 0;
  uVar12 = 0;
  if ((!bVar2 && !bVar3) && !bVar1) {
    uVar12 = uVar8;
  }
  if ((!bVar2 && !bVar3) && !bVar1) {
    uVar8 = uVar10;
  }
  if ((!bVar2 && !bVar3) && !bVar1) {
    uVar10 = uVar5;
  }
  if ((bVar2 || bVar3) || bVar1) {
    uVar6 = uVar5;
  }
  uVar7 = uVar8 >> 0x10 | uVar12 << 0x10;
  uVar5 = uVar6 >> 0x10 | uVar10 << 0x10;
  uVar11 = uVar10 >> 0x10 | uVar8 << 0x10;
  if ((bVar2 || bVar3) || bVar1) {
    iVar9 = iVar9 + -0x20;
  }
  bVar1 = uVar5 != 0;
  bVar2 = uVar7 != 0;
  bVar3 = uVar11 != 0;
  bVar4 = uVar12 >> 0x10 != 0;
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    uVar10 = uVar11;
    uVar6 = uVar5;
    uVar8 = uVar7;
  }
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    uVar12 = uVar12 >> 0x10;
  }
  uVar11 = uVar10 >> 8 | uVar8 << 0x18;
  uVar7 = uVar8 >> 8 | uVar12 << 0x18;
  uVar5 = uVar6 >> 8 | uVar10 << 0x18;
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    iVar9 = iVar9 + -0x10;
  }
  bVar1 = uVar5 != 0;
  bVar2 = uVar7 != 0;
  bVar3 = uVar11 != 0;
  bVar4 = uVar12 >> 8 != 0;
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    uVar10 = uVar11;
    uVar6 = uVar5;
    uVar8 = uVar7;
  }
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    uVar12 = uVar12 >> 8;
  }
  uVar11 = uVar10 >> 4 | uVar8 << 0x1c;
  uVar7 = uVar8 >> 4 | uVar12 << 0x1c;
  uVar5 = uVar6 >> 4 | uVar10 << 0x1c;
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    iVar9 = iVar9 + -8;
  }
  bVar1 = uVar5 != 0;
  bVar2 = uVar7 != 0;
  bVar3 = uVar11 != 0;
  bVar4 = uVar12 >> 4 != 0;
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    uVar10 = uVar11;
    uVar6 = uVar5;
    uVar8 = uVar7;
  }
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    uVar12 = uVar12 >> 4;
  }
  uVar11 = uVar10 >> 2 | uVar8 << 0x1e;
  uVar7 = uVar8 >> 2 | uVar12 << 0x1e;
  uVar5 = uVar6 >> 2 | uVar10 << 0x1e;
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    iVar9 = iVar9 + -4;
  }
  if ((uVar5 != 0 || uVar7 != 0) || (uVar11 != 0 || uVar12 >> 2 != 0)) {
    uVar12 = uVar12 >> 2;
    iVar9 = iVar9 + -2;
    uVar8 = uVar7;
    uVar10 = uVar11;
    uVar6 = uVar5;
  }
  uVar5 = (uint)((byte)uVar10 & 1) << 0x1f | uVar6 >> 1;
  if ((uVar5 != 0 || ((uVar12 & 1) != 0 || uVar8 >> 1 != 0)) ||
      ((uVar10 >> 1 != 0 || (uVar8 & 1) != 0) || uVar12 >> 1 != 0)) {
    iVar9 = iVar9 + -1;
    uVar6 = uVar5;
  }
  return iVar9 - uVar6;
}

