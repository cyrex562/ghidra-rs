
i32 __ffsti2(i128 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar7 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar5 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar4 = SUB164((undefined1  [16])a >> 0x20,0);
  uVar3 = (uint)a;
                    /* Unresolved local var: i128 n@[???]
                       Unresolved local var: u128 mask@[???]
                       Unresolved local var: u128 x@[???] */
  if ((uVar3 == 0 && uVar5 == 0) && (uVar4 == 0 && uVar7 == 0)) {
    iVar2 = 0;
  }
  else {
    uVar1 = 1;
    uVar6 = uVar5;
    if (uVar3 == 0 && uVar4 == 0) {
      uVar1 = 0x41;
      uVar6 = 0;
      uVar4 = uVar7;
      uVar3 = uVar5;
    }
    uVar5 = uVar4;
    if (uVar3 == 0) {
      uVar5 = uVar6;
      uVar3 = uVar4;
      uVar1 = uVar1 | 0x20;
    }
    uVar4 = uVar5;
    if ((uVar3 & 0xffff) == 0) {
      uVar4 = uVar5 >> 0x10;
      uVar3 = uVar3 >> 0x10 | uVar5 << 0x10;
      uVar1 = uVar1 | 0x10;
    }
    uVar5 = uVar3;
    if ((uVar3 & 0xff) == 0) {
      uVar5 = uVar3 >> 8 | uVar4 << 0x18;
      uVar1 = uVar1 | 8;
    }
    if ((uVar5 & 0xf) == 0) {
      uVar1 = uVar1 + 4;
    }
    if ((uVar3 & 0xff) == 0) {
      uVar4 = uVar4 >> 8;
    }
    if ((uVar5 & 0xf) == 0) {
      uVar5 = uVar5 >> 4 | uVar4 << 0x1c;
      uVar4 = uVar4 >> 4;
    }
    if ((uVar5 & 3) == 0) {
      uVar5 = uVar5 >> 2 | uVar4 << 0x1e;
      uVar1 = uVar1 + 2;
    }
    iVar2 = (((~uVar5 & 1) + uVar1) - (uVar5 >> (~uVar5 & 1) & 1)) + 1;
  }
  return iVar2;
}

