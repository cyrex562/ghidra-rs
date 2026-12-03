
i32 __ffsti2(i128 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  bool bVar6;
  
  uVar4 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar5 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar3 = SUB164((undefined1  [16])a >> 0x20,0);
  uVar2 = (uint)a;
                    /* Unresolved local var: i128 n@[???]
                       Unresolved local var: u128 mask@[???]
                       Unresolved local var: u128 x@[???] */
  if ((uVar2 == 0 && uVar5 == 0) && (uVar3 == 0 && uVar4 == 0)) {
    return 0;
  }
  bVar6 = uVar2 == 0 && uVar3 == 0;
  uVar1 = uVar5;
  if (bVar6) {
    uVar1 = 0;
    uVar2 = uVar5;
    uVar3 = uVar4;
  }
  uVar5 = 1;
  if (bVar6) {
    uVar5 = 0x41;
  }
  uVar4 = uVar3;
  if (uVar2 == 0) {
    uVar5 = uVar5 | 0x20;
    uVar4 = uVar1;
    uVar2 = uVar3;
  }
  bVar6 = (uVar2 & 0xffff) == 0;
  if (bVar6) {
    uVar2 = uVar2 >> 0x10 | uVar4 << 0x10;
  }
  if (bVar6) {
    uVar5 = uVar5 | 0x10;
    uVar4 = uVar4 >> 0x10;
  }
  bVar6 = (uVar2 & 0xff) == 0;
  if (bVar6) {
    uVar2 = uVar2 >> 8 | uVar4 << 0x18;
  }
  if (bVar6) {
    uVar5 = uVar5 | 8;
    uVar4 = uVar4 >> 8;
  }
  if ((uVar2 & 0xf) == 0) {
    uVar2 = uVar2 >> 4 | uVar4 << 0x1c;
    uVar5 = uVar5 + 4;
    uVar4 = uVar4 >> 4;
  }
  if ((uVar2 & 3) == 0) {
    uVar2 = uVar2 >> 2 | uVar4 << 0x1e;
    uVar5 = uVar5 + 2;
  }
  return (((~uVar2 & 1) + uVar5) - (uVar2 >> (~uVar2 & 1) & 1)) + 1;
}

