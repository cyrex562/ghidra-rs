
u32 __udivsi3(u32 n,u32 d)

{
  ulonglong uVar1;
  u32 uVar3;
  longlong lVar2;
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
    uVar6 = LZCOUNT(d) - LZCOUNT(n);
    if (((uVar6 & 0xffffffff) < 0x20) && (uVar3 = n, (uVar6 & 0xffffffff) != 0x1f)) {
      lVar2 = uVar6 + 1;
      uVar7 = (ulonglong)(n << (((uint)uVar6 ^ 0x1f) & 0x3f));
      uVar4 = (ulonglong)(n >> ((uint)lVar2 & 0x3f));
      uVar6 = 0;
      do {
                    /* Unresolved local var: i32 s@[???] */
        uVar1 = uVar7 >> 0x1f;
        uVar5 = uVar7 >> 0x1f;
        uVar7 = (uVar7 & 0x7fffffff) << 1 | uVar6;
        uVar5 = (ulonglong)d + ~((uVar4 & 0x7fffffff) << 1 | uVar5);
        uVar6 = (uVar5 & 0xffffffff) >> 0x1f;
        uVar4 = ((uVar4 & 0x7fffffff) << 1 | uVar1) -
                ((longlong)((int)uVar5 >> 0x1f) & (ulonglong)d);
        lVar2 = lVar2 + -1;
      } while (lVar2 != 0);
      return (uint)(uVar7 << 1) | (uint)uVar6;
    }
  }
  return uVar3;
}

