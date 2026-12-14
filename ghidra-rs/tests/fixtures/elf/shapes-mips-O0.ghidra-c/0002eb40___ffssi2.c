
i32 __ffssi2(i32 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
                    /* Unresolved local var: u32 x@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 mask@[???] */
  if (a == 0) {
    iVar1 = 0;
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
    uVar6 = 1;
    if ((a & 0xffffU) == 0) {
      uVar6 = 0x11;
    }
    uVar5 = uVar4;
    if ((uVar4 & 3) == 0) {
      uVar5 = uVar4 >> 2;
    }
    if ((uVar2 & 0xff) == 0) {
      uVar6 = uVar6 | 8;
    }
    if ((uVar3 & 0xf) == 0) {
      uVar6 = uVar6 | 4;
    }
    if ((uVar4 & 3) == 0) {
      uVar6 = uVar6 | 2;
    }
    iVar1 = uVar6 - ((uVar5 | 0xfffffffe) + (uVar5 >> (~uVar5 & 1) & 1));
  }
  return iVar1;
}

