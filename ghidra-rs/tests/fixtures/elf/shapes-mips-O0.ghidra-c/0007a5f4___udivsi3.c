
u32 __udivsi3(u32 n,u32 d)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  
                    /* Unresolved local var: c_uint n_uword_bits@[???]
                       Unresolved local var: c_uint sr@[???]
                       Unresolved local var: u32 carry@[???]
                       Unresolved local var: u32 q@[???]
                       Unresolved local var: u32 r@[???] */
  uVar3 = 0;
  if ((d != 0) && (n != 0)) {
    uVar5 = LZCOUNT(d) - LZCOUNT(n);
    if (uVar5 < 0x20) {
      if (uVar5 == 0x1f) {
        uVar3 = n;
      }
      else {
        iVar4 = ~LZCOUNT(d) + LZCOUNT(n);
        uVar6 = n >> (uVar5 + 1 & 0x1f);
        uVar3 = 0;
        uVar5 = n << ((uVar5 ^ 0x1f) & 0x1f);
        do {
                    /* Unresolved local var: i32 s@[???] */
          uVar1 = uVar5 >> 0x1f;
          iVar4 = iVar4 + 1;
          uVar5 = uVar5 << 1 | uVar3;
          uVar2 = d + ~(uVar6 << 1 | uVar1);
          uVar3 = uVar2 >> 0x1f;
          uVar6 = (uVar6 << 1 | uVar1) - ((int)uVar2 >> 0x1f & d);
        } while (iVar4 != 0);
        uVar3 = uVar5 << 1 | uVar3;
      }
    }
  }
  return uVar3;
}

