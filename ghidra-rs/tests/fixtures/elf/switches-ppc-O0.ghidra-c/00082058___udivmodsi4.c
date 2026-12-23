
u32 __udivmodsi4(u32 a,u32 b,u32 *rem)

{
  ulonglong uVar1;
  longlong lVar2;
  u32 uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
                    /* Unresolved local var: u32 d@[???] */
                    /* Unresolved local var: c_uint n_uword_bits@[???]
                       Unresolved local var: c_uint sr@[???]
                       Unresolved local var: u32 q@[???]
                       Unresolved local var: u32 r@[???]
                       Unresolved local var: u32 carry@[???] */
  uVar3 = 0;
  if ((b != 0) && (a != 0)) {
    uVar4 = LZCOUNT(b) - LZCOUNT(a);
    if (((uVar4 & 0xffffffff) < 0x20) && (uVar3 = a, (uVar4 & 0xffffffff) != 0x1f)) {
      lVar2 = uVar4 + 1;
      uVar5 = (ulonglong)(a << (((uint)uVar4 ^ 0x1f) & 0x3f));
      uVar6 = (ulonglong)(a >> ((uint)lVar2 & 0x3f));
      uVar4 = 0;
      do {
                    /* Unresolved local var: i32 s@[???] */
        uVar1 = uVar5 >> 0x1f;
        uVar7 = uVar5 >> 0x1f;
        uVar5 = uVar4 | (uVar5 & 0x7fffffff) << 1;
        uVar7 = (ulonglong)b + ~((uVar6 & 0x7fffffff) << 1 | uVar7);
        uVar4 = (uVar7 & 0xffffffff) >> 0x1f;
        uVar6 = ((uVar6 & 0x7fffffff) << 1 | uVar1) -
                ((longlong)((int)uVar7 >> 0x1f) & (ulonglong)b);
        lVar2 = lVar2 + -1;
      } while (lVar2 != 0);
      uVar3 = (uint)(uVar5 << 1) | (uint)uVar4;
    }
  }
  *rem = a - uVar3 * b;
  return uVar3;
}

