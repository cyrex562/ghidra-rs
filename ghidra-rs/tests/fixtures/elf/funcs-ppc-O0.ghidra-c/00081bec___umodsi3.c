
u32 __umodsi3(u32 n,u32 d)

{
  ulonglong uVar1;
  longlong lVar2;
  u32 uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
                    /* Unresolved local var: c_uint n_uword_bits@[???]
                       Unresolved local var: c_uint sr@[???]
                       Unresolved local var: u32 q@[???]
                       Unresolved local var: u32 r@[???]
                       Unresolved local var: u32 carry@[???] */
  uVar3 = 0;
  if ((d != 0) && (n != 0)) {
    uVar4 = LZCOUNT(d) - LZCOUNT(n);
    if (((uVar4 & 0xffffffff) < 0x20) && (uVar3 = n, (uVar4 & 0xffffffff) != 0x1f)) {
      lVar2 = uVar4 + 1;
      uVar5 = (ulonglong)(n << (((uint)uVar4 ^ 0x1f) & 0x3f));
      uVar6 = (ulonglong)(n >> ((uint)lVar2 & 0x3f));
      uVar4 = 0;
      do {
                    /* Unresolved local var: i32 s@[???] */
        uVar1 = uVar5 >> 0x1f;
        uVar7 = uVar5 >> 0x1f;
        uVar5 = uVar4 | (uVar5 & 0x7fffffff) << 1;
        uVar7 = (ulonglong)d + ~((uVar6 & 0x7fffffff) << 1 | uVar7);
        uVar4 = (uVar7 & 0xffffffff) >> 0x1f;
        uVar6 = ((uVar6 & 0x7fffffff) << 1 | uVar1) -
                ((longlong)((int)uVar7 >> 0x1f) & (ulonglong)d);
        lVar2 = lVar2 + -1;
      } while (lVar2 != 0);
      uVar3 = (uint)(uVar5 << 1) | (uint)uVar4;
    }
  }
  return n - uVar3 * d;
}

