
u32 __udivmodsi4(u32 a,u32 b,u32 *rem)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  
                    /* Unresolved local var: u32 d@[???] */
                    /* Unresolved local var: c_uint n_uword_bits@[???]
                       Unresolved local var: c_uint sr@[???]
                       Unresolved local var: u32 carry@[???]
                       Unresolved local var: u32 q@[???]
                       Unresolved local var: u32 r@[???] */
  uVar3 = 0;
  if ((b != 0) && (a != 0)) {
    uVar5 = LZCOUNT(b) - LZCOUNT(a);
    if ((uVar5 < 0x20) && (uVar3 = a, uVar5 != 0x1f)) {
      iVar4 = ~LZCOUNT(b) + LZCOUNT(a);
      uVar6 = a >> (uVar5 + 1 & 0x1f);
      uVar3 = 0;
      uVar5 = a << ((uVar5 ^ 0x1f) & 0x1f);
      do {
                    /* Unresolved local var: i32 s@[???] */
        uVar1 = uVar5 >> 0x1f;
        iVar4 = iVar4 + 1;
        uVar5 = uVar3 | uVar5 << 1;
        uVar2 = b + ~(uVar6 << 1 | uVar1);
        uVar3 = uVar2 >> 0x1f;
        uVar6 = (uVar6 << 1 | uVar1) - ((int)uVar2 >> 0x1f & b);
      } while (iVar4 != 0);
      uVar3 = uVar5 << 1 | uVar3;
    }
  }
  *rem = a - uVar3 * b;
  return uVar3;
}

