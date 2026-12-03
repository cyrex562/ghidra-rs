
u32 __umodsi3(u32 n,u32 d)

{
  uint uVar1;
  u32 uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  bool bVar6;
  
                    /* Unresolved local var: c_uint n_uword_bits@[???]
                       Unresolved local var: c_uint sr@[???]
                       Unresolved local var: u32 carry@[???]
                       Unresolved local var: u32 q@[???]
                       Unresolved local var: u32 r@[???] */
  if (d == 0 || n == 0) {
    return n;
  }
  uVar3 = LZCOUNT(d) - LZCOUNT(n);
  uVar2 = 0;
  if ((uVar3 < 0x20) && (uVar2 = n, (uVar3 ^ 0x1f) != 0)) {
    iVar5 = ~LZCOUNT(d) + LZCOUNT(n);
    uVar1 = n << ((uVar3 ^ 0x1f) & 0xff);
    uVar4 = n >> (uVar3 + 1 & 0xff);
    uVar3 = 0;
    do {
                    /* Unresolved local var: i32 s@[???] */
      uVar4 = uVar4 << 1 | uVar1 >> 0x1f;
      uVar1 = uVar3 | uVar1 << 1;
      uVar3 = ~uVar4;
      if ((int)(d + uVar3) < 0) {
        uVar4 = uVar4 - d;
      }
      bVar6 = iVar5 != -1;
      iVar5 = iVar5 + 1;
      uVar3 = d + uVar3 >> 0x1f;
    } while (bVar6);
    uVar2 = uVar3 | uVar1 << 1;
  }
  return n - uVar2 * d;
}

