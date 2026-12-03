
f64 ldexp__func_38(f64 x,i32 n)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  bool bVar12;
  uint uVar13;
  f64 fVar14;
  undefined8 uVar15;
  
                    /* Unresolved local var: u64 mantissa_mask@[???]
                       Unresolved local var: u64 repr@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???] */
  if (!NAN((double)x)) {
    uVar7 = (uint)((ulonglong)x >> 0x20);
    uVar13 = SUB84(x,0);
                    /* Unresolved local var: u64 remove_sign@[???] */
    if ((uVar7 & 0x7fffffff) < 0x7ff00000) {
      iVar8 = (int)((ulonglong)((longlong)x << 1) >> 0x20);
      iVar10 = LZCOUNT((int)((longlong)x << 1)) + 0x20;
      if (iVar8 != 0) {
        iVar10 = LZCOUNT(iVar8);
      }
      uVar9 = (uVar7 & 0x7fffffff) >> 0x14;
      if ((uVar7 & 0x7fffffff) >> 0x14 == 0) {
        uVar9 = 0xb - iVar10;
      }
      if (n < 0) {
        if (n <= (int)-uVar9) {
                    /* Unresolved local var: u64 result@[???]
                       Unresolved local var: u6 shift@[???]
                       Unresolved local var: bool exact_tie@[???] */
          if (n < (int)(-0x34 - uVar9)) {
            return (f64)((ulonglong)(uVar7 & 0x80000000) << 0x20);
          }
          uVar6 = uVar7 & 0xfffff;
          iVar8 = 1 - (n + uVar9);
          if (0 < (int)uVar9) {
            uVar6 = uVar6 | 0x100000;
          }
          if (-n < iVar8) {
            iVar8 = -n;
          }
          uVar5 = iVar8 - 1U & 0x3f;
          uVar9 = uVar13 >> uVar5 | uVar6 << (0x20 - uVar5 & 0xff);
          uVar11 = uVar5 - 0x20;
          if (-1 < (int)uVar11) {
            uVar9 = uVar6 >> (uVar11 & 0xff);
          }
          uVar6 = uVar6 >> uVar5;
          if (-1 < (int)uVar11) {
            uVar6 = 0;
          }
          uVar6 = uVar6 + (0xfffffffe < uVar9);
          bVar2 = (byte)((ulonglong)x >> 0x20);
          bVar3 = (byte)((ulonglong)x >> 0x28);
          bVar4 = (byte)((ulonglong)x >> 0x30);
          bVar1 = (byte)((ulonglong)x >> 0x38);
          uVar11 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                            bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                          bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                        bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                           (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                            bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                          bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                        bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                           (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                            bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                          bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                        bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                           (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                            bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                          bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                        bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
          bVar2 = SUB81(x,0);
          bVar3 = (byte)((ulonglong)x >> 8);
          bVar4 = (byte)((ulonglong)x >> 0x10);
          bVar1 = (byte)((ulonglong)x >> 0x18);
          if (uVar13 != 0) {
            uVar11 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                             (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                              bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                            bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                          bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                             (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                              bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                            bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                          bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                             (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                              bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                            bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                          bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
          }
          return (f64)CONCAT44(uVar6 >> 1 | uVar7 & 0x80000000,
                               ((uint)((byte)uVar6 & 1) << 0x1f | uVar9 + 1 >> 1) &
                               ~(uint)(uVar11 == uVar5));
        }
      }
      else {
        if ((int)(0x7fe - uVar9) < n) {
          uVar15 = VectorShiftLeft(0x8000000080000000,0x20,0x40,0);
          fVar14 = (f64)VectorBitwiseInsertIfFalse(x,0x7ff0000000000000,uVar15);
          return fVar14;
        }
        iVar8 = uVar9 + n;
        if (iVar8 < 1) {
          uVar9 = uVar13 >> (0x20U - n & 0xff) | uVar7 << (n & 0xffU);
          bVar12 = (int)(n - 0x20U) < 0;
          if (!bVar12) {
            uVar9 = uVar13 << (n - 0x20U & 0xff);
          }
LAB_0002da6c:
          iVar8 = uVar13 << (n & 0xffU);
          if (!bVar12) {
            iVar8 = 0;
          }
          return (f64)CONCAT44(uVar9 | uVar7 & 0x80000000,iVar8);
        }
        if ((int)uVar9 < 1) {
                    /* Unresolved local var: u64 result@[???] */
          n = 1 - uVar9;
          uVar6 = uVar13 >> (0x20U - n & 0xff) | uVar7 << (n & 0xffU);
          bVar12 = (int)(-uVar9 - 0x1f) < 0;
          if (!bVar12) {
            uVar6 = uVar13 << (-uVar9 - 0x1f & 0xff);
          }
          uVar9 = uVar6 & 0xfffff | iVar8 * 0x100000;
          goto LAB_0002da6c;
        }
      }
      x = (f64)(((ulonglong)(uVar7 + n * 0x100000) << 0x20) + ((ulonglong)x & 0xffffffff));
    }
  }
  return x;
}

