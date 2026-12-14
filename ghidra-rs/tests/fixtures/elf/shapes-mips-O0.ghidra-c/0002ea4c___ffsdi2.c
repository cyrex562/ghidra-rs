
i32 __ffsdi2(i64 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  
                    /* Unresolved local var: i64 n@[???]
                       Unresolved local var: u64 mask@[???]
                       Unresolved local var: u64 x@[???] */
  if (a == 0) {
    iVar2 = 0;
  }
  else {
    uVar1 = 1;
    if ((int)a == 0) {
      uVar1 = 0x21;
      a = (ulonglong)a >> 0x20;
    }
    if ((a & 0xffffU) == 0) {
      uVar1 = uVar1 | 0x10;
      a = (ulonglong)a >> 0x10;
    }
    uVar4 = (uint)((ulonglong)a >> 0x20);
    uVar3 = (uint)a;
    if ((a & 0xffU) == 0) {
      uVar3 = (uint)a >> 8 | uVar4 << 0x18;
      uVar1 = uVar1 | 8;
    }
    if ((uVar3 & 0xf) == 0) {
      uVar1 = uVar1 | 4;
    }
    if ((a & 0xffU) == 0) {
      uVar4 = uVar4 >> 8;
    }
    if ((uVar3 & 0xf) == 0) {
      uVar3 = uVar3 >> 4 | uVar4 << 0x1c;
      uVar4 = uVar4 >> 4;
    }
    if ((uVar3 & 3) == 0) {
      uVar3 = uVar3 >> 2 | uVar4 << 0x1e;
      uVar1 = uVar1 + 2;
    }
    iVar2 = (((~uVar3 & 1) + uVar1) - (uVar3 >> (~uVar3 & 1) & 1)) + 1;
  }
  return iVar2;
}

