
i32 __ctzsi2(i32 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: u32 x@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 mask@[???] */
  if (a == 0) {
    iVar1 = 0x20;
  }
  else {
    uVar2 = a;
    if ((a & 0xffffU) == 0) {
      uVar2 = (uint)a >> 0x10;
    }
    uVar3 = uVar2;
    if ((uVar2 & 0xff) == 0) {
      uVar3 = uVar2 >> 8;
    }
    uVar4 = uVar3;
    if ((uVar3 & 0xf) == 0) {
      uVar4 = uVar3 >> 4;
    }
    uVar5 = 1;
    if ((a & 0xffffU) == 0) {
      uVar5 = 0x11;
    }
    if ((uVar2 & 0xff) == 0) {
      uVar5 = uVar5 | 8;
    }
    if ((uVar3 & 0xf) == 0) {
      uVar5 = uVar5 | 4;
    }
    if ((uVar4 & 3) == 0) {
      uVar5 = uVar5 | 2;
    }
    if ((uVar4 & 3) == 0) {
      uVar4 = uVar4 >> 2;
    }
    iVar1 = ((~uVar4 & 1) + uVar5) - (uVar4 >> (~uVar4 & 1) & 1);
  }
  return iVar1;
}

