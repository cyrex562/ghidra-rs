
i32 __clzti2(i128 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  
  uVar3 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar9 = SUB164((undefined1  [16])a >> 0x40,0);
                    /* Unresolved local var: u128 x@[???]
                       Unresolved local var: i128 n@[???]
                       Unresolved local var: u128 y@[???] */
  iVar12 = 0x40;
  if (uVar9 == 0 && uVar3 == 0) {
    iVar12 = 0x80;
    uVar6 = uVar9;
    uVar9 = (uint)a;
    uVar3 = SUB164((undefined1  [16])a >> 0x20,0);
    uVar2 = uVar3;
  }
  else {
    uVar2 = 0;
    uVar6 = 0;
  }
  uVar4 = uVar2;
  if ((uVar3 == 0 && uVar2 == 0) && uVar6 == 0) {
    uVar4 = uVar6;
  }
  uVar8 = uVar2;
  if ((uVar3 != 0 || uVar2 != 0) || uVar6 != 0) {
    uVar8 = 0;
  }
  uVar1 = uVar6;
  if ((uVar3 == 0 && uVar2 == 0) && uVar6 == 0) {
    uVar1 = uVar3;
  }
  uVar13 = uVar3;
  if ((uVar3 == 0 && uVar2 == 0) && uVar6 == 0) {
    uVar13 = uVar9;
  }
  uVar10 = uVar4 >> 0x10 | uVar8 << 0x10;
  uVar5 = uVar13 >> 0x10 | uVar1 << 0x10;
  uVar11 = uVar1 >> 0x10 | uVar4 << 0x10;
  uVar14 = uVar8 >> 0x10;
  uVar9 = uVar14;
  if ((uVar5 == 0 && uVar10 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    uVar9 = uVar8;
  }
  uVar8 = uVar10;
  if ((uVar5 == 0 && uVar10 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    uVar8 = uVar4;
  }
  uVar4 = uVar11;
  if ((uVar5 == 0 && uVar10 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    uVar4 = uVar1;
  }
  uVar1 = uVar5;
  if ((uVar5 == 0 && uVar10 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    uVar1 = uVar13;
  }
  iVar7 = iVar12 + -0x20;
  if ((uVar3 == 0 && uVar2 == 0) && uVar6 == 0) {
    iVar7 = iVar12;
  }
  uVar3 = uVar8 >> 8 | uVar9 << 0x18;
  uVar2 = uVar1 >> 8 | uVar4 << 0x18;
  uVar6 = uVar4 >> 8 | uVar8 << 0x18;
  uVar13 = uVar9 >> 8;
  iVar12 = iVar7 + -0x10;
  if ((uVar5 == 0 && uVar10 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    iVar12 = iVar7;
  }
  uVar5 = uVar3;
  if ((uVar2 == 0 && uVar3 == 0) && (uVar6 == 0 && uVar13 == 0)) {
    uVar5 = uVar8;
  }
  uVar8 = uVar13;
  if ((uVar2 == 0 && uVar3 == 0) && (uVar6 == 0 && uVar13 == 0)) {
    uVar8 = uVar9;
  }
  uVar9 = uVar6;
  if ((uVar2 == 0 && uVar3 == 0) && (uVar6 == 0 && uVar13 == 0)) {
    uVar9 = uVar4;
  }
  uVar4 = uVar2;
  if ((uVar2 == 0 && uVar3 == 0) && (uVar6 == 0 && uVar13 == 0)) {
    uVar4 = uVar1;
  }
  uVar1 = uVar5 >> 4 | uVar8 << 0x1c;
  uVar10 = uVar4 >> 4 | uVar9 << 0x1c;
  uVar11 = uVar9 >> 4 | uVar5 << 0x1c;
  uVar14 = uVar8 >> 4;
  iVar7 = iVar12 + -8;
  if ((uVar2 == 0 && uVar3 == 0) && (uVar6 == 0 && uVar13 == 0)) {
    iVar7 = iVar12;
  }
  uVar3 = uVar14;
  if ((uVar10 == 0 && uVar1 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    uVar3 = uVar8;
  }
  uVar2 = uVar1;
  if ((uVar10 == 0 && uVar1 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    uVar2 = uVar5;
  }
  uVar6 = uVar11;
  if ((uVar10 == 0 && uVar1 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    uVar6 = uVar9;
  }
  uVar9 = uVar10;
  if ((uVar10 == 0 && uVar1 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    uVar9 = uVar4;
  }
  uVar4 = uVar2 >> 2 | uVar3 << 0x1e;
  uVar8 = uVar9 >> 2 | uVar6 << 0x1e;
  uVar13 = uVar6 >> 2 | uVar2 << 0x1e;
  uVar5 = uVar3 >> 2;
  iVar12 = iVar7 + -4;
  if ((uVar10 == 0 && uVar1 == 0) && (uVar11 == 0 && uVar14 == 0)) {
    iVar12 = iVar7;
  }
  uVar1 = uVar5;
  if ((uVar8 == 0 && uVar4 == 0) && (uVar13 == 0 && uVar5 == 0)) {
    uVar1 = uVar3;
  }
  uVar3 = uVar4;
  if ((uVar8 == 0 && uVar4 == 0) && (uVar13 == 0 && uVar5 == 0)) {
    uVar3 = uVar2;
  }
  uVar2 = uVar8;
  if ((uVar8 == 0 && uVar4 == 0) && (uVar13 == 0 && uVar5 == 0)) {
    uVar2 = uVar9;
  }
  uVar9 = uVar13;
  if ((uVar8 == 0 && uVar4 == 0) && (uVar13 == 0 && uVar5 == 0)) {
    uVar9 = uVar6;
  }
  uVar6 = uVar2 >> 1 | uVar9 << 0x1f;
  uVar9 = (uVar9 | uVar1) >> 1;
  iVar7 = iVar12 + -2;
  if ((uVar8 == 0 && uVar4 == 0) && (uVar13 == 0 && uVar5 == 0)) {
    iVar7 = iVar12;
  }
  if ((uVar6 != 0 || (uVar3 >> 1 != 0 || uVar1 << 0x1f != 0)) || (uVar9 != 0 || uVar3 << 0x1f != 0))
  {
    uVar2 = uVar6;
  }
  return (iVar7 - (uint)((uVar6 != 0 || (uVar3 >> 1 != 0 || uVar1 << 0x1f != 0)) ||
                        (uVar9 != 0 || uVar3 << 0x1f != 0))) - uVar2;
}

