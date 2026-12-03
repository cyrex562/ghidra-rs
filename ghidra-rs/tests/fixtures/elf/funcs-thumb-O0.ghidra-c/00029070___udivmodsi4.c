
u32 __udivmodsi4(u32 a,u32 b,u32 *rem)

{
  uint uVar1;
  u32 uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  bool bVar6;
  
                    /* Unresolved local var: u32 d@[???]
                       Unresolved local var: c_uint n_uword_bits@[???]
                       Unresolved local var: c_uint sr@[???]
                       Unresolved local var: u32 carry@[???]
                       Unresolved local var: u32 q@[???]
                       Unresolved local var: u32 r@[???] */
  if (b == 0 || a == 0) {
    *rem = a;
    return 0;
  }
  uVar3 = LZCOUNT(b) - LZCOUNT(a);
  uVar2 = 0;
  if ((uVar3 < 0x20) && (uVar2 = a, (uVar3 ^ 0x1f) != 0)) {
    iVar4 = ~LZCOUNT(b) + LZCOUNT(a);
    uVar1 = a << ((uVar3 ^ 0x1f) & 0xff);
    uVar5 = 0;
    uVar3 = a >> (uVar3 + 1 & 0xff);
    do {
                    /* Unresolved local var: i32 s@[???] */
      uVar3 = uVar3 << 1 | uVar1 >> 0x1f;
      uVar1 = uVar5 | uVar1 << 1;
      uVar5 = ~uVar3;
      if ((int)(b + uVar5) < 0) {
        uVar3 = uVar3 - b;
      }
      bVar6 = iVar4 != -1;
      iVar4 = iVar4 + 1;
      uVar5 = b + uVar5 >> 0x1f;
    } while (bVar6);
    uVar2 = uVar5 | uVar1 << 1;
  }
  *rem = a - uVar2 * b;
  return uVar2;
}

