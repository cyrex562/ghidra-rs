
/* WARNING: Unknown calling convention */

f64 fma_f64(f64 x,f64 y,f64 z)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  bool bVar11;
  f64 fVar12;
  double dVar13;
  uint uVar14;
  uint uVar15;
  double dVar16;
  double a;
  double dVar17;
  undefined8 uVar18;
  double dVar19;
  double dVar20;
  double dVar21;
  double dVar22;
  
                    /* Unresolved local var: math.frexp.Frexp(f64) x1@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: f64 xs@[???]
                       Unresolved local var: math.frexp.Frexp(f64) x2@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: f64 ys@[???]
                       Unresolved local var: i32 spread@[???]
                       Unresolved local var: math.frexp.Frexp(f64) x3@[???]
                       Unresolved local var: i32 ez@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: compiler_rt.fma.dd r@[???]
                       Unresolved local var: compiler_rt.fma.dd xy@[???]
                       Unresolved local var: f64 adj@[???] */
  uVar9 = (uint)((ulonglong)x >> 0x20);
  uVar4 = SUB84(x,0);
                    /* Unresolved local var: u64 remove_sign@[???] */
  if (0x7fefffff < (uVar9 & 0x7fffffff)) {
LAB_00041500:
    return (f64)((double)z + (double)x * (double)y);
  }
                    /* Unresolved local var: u64 remove_sign@[???] */
  uVar6 = (uint)((ulonglong)y >> 0x20);
  uVar14 = SUB84(y,0);
  if (0x7fefffff < (uVar6 & 0x7fffffff)) goto LAB_00041500;
                    /* Unresolved local var: u64 remove_sign@[???] */
  uVar10 = (uint)((ulonglong)z >> 0x20);
  uVar15 = SUB84(z,0);
  if (0x7fefffff < (uVar10 & 0x7fffffff)) {
    return z;
  }
  if ((double)x == 0.0 || ((double)x == 0.0 || (double)y == 0.0)) goto LAB_00041500;
  if ((double)z == 0.0) {
    return (f64)((double)x * (double)y);
  }
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
  uVar7 = (uVar9 & 0x7fffffff) >> 0x14;
  if (uVar7 == 0x7ff) {
LAB_000415c4:
    iVar2 = 0;
  }
  else if (uVar7 == 0) {
    if (uVar4 == 0 && ((ulonglong)x & 0xfffff00000000) == 0) goto LAB_000415c4;
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
    iVar2 = (int)((ulonglong)((longlong)x << 0xc) >> 0x20);
    uVar7 = LZCOUNT((int)((longlong)x << 0xc)) + 0x20;
    if (iVar2 != 0) {
      uVar7 = LZCOUNT(iVar2);
    }
                    /* Unresolved local var: bool is_shl@[???] */
    uVar8 = uVar7 - 0x1f;
    uVar3 = uVar4 >> (0x1f - uVar7 & 0xff) | uVar9 << uVar7 + 1;
    uVar9 = uVar9 & 0x80000000;
    if (-1 < (int)uVar8) {
      uVar3 = uVar4 << (uVar8 & 0xff);
    }
    iVar1 = uVar4 << uVar7 + 1;
    if (-1 < (int)uVar8) {
      iVar1 = 0;
    }
    bVar11 = (uVar7 & 0x3f) < 0x33;
    if (bVar11) {
      uVar9 = uVar9 | uVar3 & 0xfffff;
    }
    iVar2 = -0x3fe - uVar7;
    if (!bVar11) {
      iVar1 = 0;
    }
    x = (f64)(CONCAT44(uVar9,iVar1) | 0x3fe0000000000000);
  }
  else {
    x = (f64)((ulonglong)x & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar2 = (uVar9 >> 0x14 & 0x7ff) - 0x3fe;
  }
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
  uVar9 = (uVar6 & 0x7fffffff) >> 0x14;
  if (uVar9 == 0x7ff) {
LAB_0004166c:
    iVar1 = 0;
  }
  else if (uVar9 == 0) {
    if (uVar14 == 0 && ((ulonglong)y & 0xfffff00000000) == 0) goto LAB_0004166c;
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
    iVar1 = (int)((ulonglong)((longlong)y << 0xc) >> 0x20);
    uVar9 = LZCOUNT((int)((longlong)y << 0xc)) + 0x20;
    if (iVar1 != 0) {
      uVar9 = LZCOUNT(iVar1);
    }
                    /* Unresolved local var: bool is_shl@[???] */
    uVar7 = uVar9 - 0x1f;
    uVar4 = uVar14 >> (0x1f - uVar9 & 0xff) | uVar6 << uVar9 + 1;
    uVar6 = uVar6 & 0x80000000;
    if (-1 < (int)uVar7) {
      uVar4 = uVar14 << (uVar7 & 0xff);
    }
    iVar5 = uVar14 << uVar9 + 1;
    if (-1 < (int)uVar7) {
      iVar5 = 0;
    }
    bVar11 = (uVar9 & 0x3f) < 0x33;
    if (bVar11) {
      uVar6 = uVar6 | uVar4 & 0xfffff;
    }
    iVar1 = -0x3fe - uVar9;
    if (!bVar11) {
      iVar5 = 0;
    }
    y = (f64)(CONCAT44(uVar6,iVar5) | 0x3fe0000000000000);
  }
  else {
    y = (f64)((ulonglong)y & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar1 = (uVar6 >> 0x14 & 0x7ff) - 0x3fe;
  }
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
  uVar9 = (uVar10 & 0x7fffffff) >> 0x14;
  if (uVar9 != 0x7ff) {
    if (uVar9 != 0) {
      z = (f64)((ulonglong)z & 0x800fffffffffffff | 0x3fe0000000000000);
      iVar5 = (uVar10 >> 0x14 & 0x7ff) - 0x3fe;
      goto LAB_0004173c;
    }
    if (uVar15 != 0 || ((ulonglong)z & 0xfffff00000000) != 0) {
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
      iVar5 = (int)((ulonglong)((longlong)z << 0xc) >> 0x20);
      uVar9 = LZCOUNT((int)((longlong)z << 0xc)) + 0x20;
      if (iVar5 != 0) {
        uVar9 = LZCOUNT(iVar5);
      }
                    /* Unresolved local var: bool is_shl@[???] */
      uVar6 = uVar9 - 0x1f;
      uVar4 = uVar15 >> (0x1f - uVar9 & 0xff) | uVar10 << uVar9 + 1;
      if (-1 < (int)uVar6) {
        uVar4 = uVar15 << (uVar6 & 0xff);
      }
      iVar5 = uVar15 << uVar9 + 1;
      if (-1 < (int)uVar6) {
        iVar5 = 0;
      }
      uVar10 = uVar10 & 0x80000000;
      if ((uVar9 & 0x3f) < 0x33) {
        uVar10 = uVar10 | uVar4 & 0xfffff;
      }
      else {
        iVar5 = 0;
      }
      z = (f64)(CONCAT44(uVar10,iVar5) | 0x3fe0000000000000);
      iVar5 = -0x3fe - uVar9;
      goto LAB_0004173c;
    }
  }
  iVar5 = 0;
LAB_0004173c:
  iVar1 = iVar1 + iVar2;
  dVar16 = (double)(((ulonglong)x & 0xffffffff00000000) + ((ulonglong)x & 0xffffffff));
  dVar17 = (double)(((ulonglong)y & 0xffffffff00000000) + ((ulonglong)y & 0xffffffff));
  fVar12 = (f64)(((ulonglong)z & 0xffffffff00000000) + ((ulonglong)z & 0xffffffff));
  if (iVar1 - iVar5 < 0x6b) {
    dVar13 = (double)ldexp__func_38(fVar12,-(iVar1 - iVar5));
  }
  else {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
    uVar18 = VectorShiftLeft(0x8000000080000000,0x20,0x40,0);
    dVar13 = (double)VectorBitwiseInsertIfFalse(fVar12,DAT_000418e0,uVar18);
  }
                    /* Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 split@[???]
                       Unresolved local var: f64 p@[???]
                       Unresolved local var: f64 hb@[???]
                       Unresolved local var: f64 ha@[???]
                       Unresolved local var: f64 lb@[???]
                       Unresolved local var: f64 la@[???]
                       Unresolved local var: f64 q@[???] */
  dVar20 = dVar17 * DAT_000418e8 + (dVar17 - dVar17 * DAT_000418e8);
  dVar19 = dVar16 * DAT_000418e8 + (dVar16 - dVar16 * DAT_000418e8);
  dVar22 = dVar19 * (dVar17 - dVar20) + (dVar16 - dVar19) * dVar20;
  dVar21 = dVar19 * dVar20 + dVar22;
                    /* Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 s@[???] */
  a = dVar21 + dVar13;
  dVar16 = dVar22 + (dVar19 * dVar20 - dVar21) + (dVar16 - dVar19) * (dVar17 - dVar20);
  if (a == 0.0) {
    fVar12 = ldexp__func_38((f64)dVar16,iVar1);
    return (f64)(a + (double)fVar12);
  }
  dVar17 = (dVar13 - (a - dVar21)) + (dVar21 - (a - (a - dVar21)));
                    /* Unresolved local var: compiler_rt.fma.dd sum@[???]
                       Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 s@[???] */
  fVar12 = (f64)(dVar16 + dVar17);
  dVar16 = (dVar16 - ((double)fVar12 - dVar17)) +
           (dVar17 - ((double)fVar12 - ((double)fVar12 - dVar17)));
  if (dVar16 != 0.0) {
                    /* Unresolved local var: u64 uhii@[???] */
    uVar9 = (uint)((ulonglong)fVar12 >> 0x20);
    if (((ulonglong)fVar12 & 1) == 0) {
                    /* Unresolved local var: u64 uloi@[???] */
      uVar6 = SUB84(fVar12,0) | 1;
      uVar4 = ((uint)((ulonglong)dVar16 >> 0x20) ^ uVar9) >> 0x1e;
      fVar12 = (f64)CONCAT44(uVar9 - (uVar6 < uVar4),uVar6 - uVar4);
    }
  }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: i32 e@[???]
                       Unresolved local var: u64 u@[???] */
  iVar2 = SUB84(a,0);
  uVar9 = (uint)((ulonglong)a >> 0x20) & 0x7fffffff;
  if (uVar9 >> 0x14 == 0x7ff) {
    iVar5 = 0x7fffffff;
    if (0x7fefffff < uVar9 && (uint)(iVar2 == 0) <= 0x7ff00000 - uVar9) {
      iVar5 = -0x80000000;
    }
  }
  else if (uVar9 >> 0x14 == 0) {
    if (iVar2 == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
      iVar5 = -0x80000000;
    }
    else {
      iVar5 = LZCOUNT(iVar2) + 0x20;
      if (((ulonglong)a & 0x7fffffff00000000) != 0) {
        iVar5 = LZCOUNT(uVar9);
      }
      iVar5 = -0x3f3 - iVar5;
    }
  }
  else {
    iVar5 = (uVar9 >> 0x14) - 0x3ff;
  }
  if (iVar5 + iVar1 < -0x3fe) {
    fVar12 = add_and_denorm((f64)a,fVar12,iVar1);
    return fVar12;
  }
  fVar12 = ldexp__func_38((f64)(a + (double)fVar12),iVar1);
  return fVar12;
}

