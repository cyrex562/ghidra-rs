
u32 __aeabi_uidiv(u32 n,u32 d)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  bool bVar5;
  
                    /* Unresolved local var: c_uint n_uword_bits@[???]
                       Unresolved local var: c_uint sr@[???]
                       Unresolved local var: u32 carry@[???]
                       Unresolved local var: u32 q@[???]
                       Unresolved local var: u32 r@[???] */
  if (d != 0 && n != 0) {
    uVar4 = LZCOUNT(d) - LZCOUNT(n);
    if (uVar4 < 0x20) {
      if ((uVar4 ^ 0x1f) == 0) {
        return n;
      }
      iVar3 = ~LZCOUNT(d) + LZCOUNT(n);
      uVar1 = n << ((uVar4 ^ 0x1f) & 0xff);
      uVar2 = n >> (uVar4 + 1 & 0xff);
      uVar4 = 0;
      do {
                    /* Unresolved local var: i32 s@[???] */
        uVar2 = uVar2 << 1 | uVar1 >> 0x1f;
        uVar1 = uVar4 | uVar1 << 1;
        uVar4 = ~uVar2;
        if ((int)(d + uVar4) < 0) {
          uVar2 = uVar2 - d;
        }
        bVar5 = iVar3 != -1;
        iVar3 = iVar3 + 1;
        uVar4 = d + uVar4 >> 0x1f;
      } while (bVar5);
      return uVar4 | uVar1 << 1;
    }
  }
  return 0;
}

