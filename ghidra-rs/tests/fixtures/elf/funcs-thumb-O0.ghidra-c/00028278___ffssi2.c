
i32 __ffssi2(i32 a)

{
  uint uVar1;
  bool bVar2;
  
                    /* Unresolved local var: u32 x@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 mask@[???] */
  if (a == 0) {
    return 0;
  }
  uVar1 = 1;
  if ((a & 0xffffU) == 0) {
    a = (uint)a >> 0x10;
    uVar1 = 0x11;
  }
  if ((a & 0xffU) == 0) {
    uVar1 = uVar1 | 8;
    a = (uint)a >> 8;
  }
  if ((a & 0xfU) == 0) {
    uVar1 = uVar1 | 4;
    a = (uint)a >> 4;
  }
  bVar2 = (a & 3U) == 0;
  if (bVar2) {
    a = (uint)a >> 2;
  }
  if (bVar2) {
    uVar1 = uVar1 | 2;
  }
  return uVar1 - ((a | 0xfffffffeU) + ((uint)a >> (~a & 1U) & 1));
}

