
f64 fma_f64(f64 x,f64 y,f64 z)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  i32 n;
  int iVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  double in_f0_1;
  double dVar13;
  f64 fVar14;
  double in_f2_3;
  f64 in_f4_5;
  double dVar15;
  double dVar16;
  double dVar17;
  i32 unaff_f20;
  double dVar18;
  
                    /* Unresolved local var: math.frexp.Frexp(f64) x1@[???]
                       Unresolved local var: f64 xs@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: math.frexp.Frexp(f64) x2@[???]
                       Unresolved local var: f64 ys@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: i32 spread@[???]
                       Unresolved local var: math.frexp.Frexp(f64) x3@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: i32 ez@[???]
                       Unresolved local var: compiler_rt.fma.dd r@[???]
                       Unresolved local var: compiler_rt.fma.dd xy@[???]
                       Unresolved local var: f64 adj@[???] */
  uVar4 = (uint)((ulonglong)in_f0_1 >> 0x20);
                    /* Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 remove_sign@[???] */
  if (((uVar4 & 0x7ff00000) >> 0x14 < 0x7ff) &&
     (uVar5 = (uint)((ulonglong)in_f2_3 >> 0x20), (uVar5 & 0x7ff00000) >> 0x14 < 0x7ff)) {
                    /* Unresolved local var: u64 remove_sign@[???] */
    uVar11 = (uint)((ulonglong)in_f4_5 >> 0x20);
    if ((uVar11 & 0x7ff00000) >> 0x14 < 0x7ff) {
      if ((in_f0_1 == 0.0) || (in_f2_3 == 0.0)) {
        in_f4_5 = (f64)(in_f0_1 * in_f2_3 + (double)in_f4_5);
      }
      else if ((double)in_f4_5 == 0.0) {
        in_f4_5 = (f64)(in_f0_1 * in_f2_3);
      }
      else {
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
        uVar3 = (uVar4 & 0x7fffffff) >> 0x14;
        uVar12 = SUB84(in_f0_1,0);
        if (uVar3 == 0x7ff) {
          n = 0;
        }
        else if (uVar3 == 0) {
          if (uVar12 == 0 && ((ulonglong)in_f0_1 & 0xfffff00000000) == 0) {
            n = 0;
          }
          else {
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
            uVar2 = uVar4 << 0xc | uVar12 >> 0x14;
            uVar3 = LZCOUNT(uVar12 << 0xc) + 0x20;
            if (uVar2 != 0) {
              uVar3 = LZCOUNT(uVar2);
            }
            uVar2 = uVar3 + 1;
            n = -0x3fe - uVar3;
                    /* Unresolved local var: bool is_shl@[???] */
            uVar8 = uVar12 << (uVar2 & 0x1f);
            uVar6 = uVar12 >> 1;
            bVar1 = 0x32 < (uVar3 & 0x3f);
            uVar12 = uVar8;
            if ((uVar2 & 0x20) != 0) {
              uVar12 = 0;
            }
            if (bVar1) {
              uVar12 = 0;
            }
            uVar3 = uVar4 << (uVar2 & 0x1f) | uVar6 >> ((uVar2 & 0x3f ^ 0x1f) & 0x1f);
            if ((uVar2 & 0x20) != 0) {
              uVar3 = uVar8;
            }
            uVar3 = uVar3 & 0xfffff;
            if (bVar1) {
              uVar3 = 0;
            }
            uVar4 = uVar4 & 0x80000000 | uVar3 | 0x3fe00000;
          }
        }
        else {
          uVar3 = uVar4 >> 0x14;
          uVar4 = uVar4 & 0x800fffff | 0x3fe00000;
          n = (uVar3 & 0x7ff) - 0x3fe;
        }
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
        uVar3 = (uVar5 & 0x7fffffff) >> 0x14;
        uVar2 = SUB84(in_f2_3,0);
        if (uVar3 == 0x7ff) {
          iVar7 = 0;
        }
        else if (uVar3 == 0) {
          if (uVar2 == 0 && ((ulonglong)in_f2_3 & 0xfffff00000000) == 0) {
            iVar7 = 0;
          }
          else {
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
            uVar6 = uVar5 << 0xc | uVar2 >> 0x14;
            uVar3 = LZCOUNT(uVar2 << 0xc) + 0x20;
            if (uVar6 != 0) {
              uVar3 = LZCOUNT(uVar6);
            }
            uVar6 = uVar3 + 1;
            iVar7 = -0x3fe - uVar3;
                    /* Unresolved local var: bool is_shl@[???] */
            uVar10 = uVar2 << (uVar6 & 0x1f);
            uVar8 = uVar2 >> 1;
            bVar1 = 0x32 < (uVar3 & 0x3f);
            uVar2 = uVar10;
            if ((uVar6 & 0x20) != 0) {
              uVar2 = 0;
            }
            if (bVar1) {
              uVar2 = 0;
            }
            uVar3 = uVar5 << (uVar6 & 0x1f) | uVar8 >> ((uVar6 & 0x3f ^ 0x1f) & 0x1f);
            if ((uVar6 & 0x20) != 0) {
              uVar3 = uVar10;
            }
            uVar3 = uVar3 & 0xfffff;
            if (bVar1) {
              uVar3 = 0;
            }
            uVar5 = uVar5 & 0x80000000 | uVar3 | 0x3fe00000;
          }
        }
        else {
          uVar3 = uVar5 >> 0x14;
          uVar5 = uVar5 & 0x800fffff | 0x3fe00000;
          iVar7 = (uVar3 & 0x7ff) - 0x3fe;
        }
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
        uVar3 = (uVar11 & 0x7fffffff) >> 0x14;
        uVar6 = SUB84(in_f4_5,0);
        if (uVar3 == 0x7ff) {
          iVar9 = 0;
        }
        else if (uVar3 == 0) {
          if (uVar6 == 0 && ((ulonglong)in_f4_5 & 0xfffff00000000) == 0) {
            iVar9 = 0;
          }
          else {
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
            uVar3 = uVar11 << 0xc | uVar6 >> 0x14;
            iVar9 = LZCOUNT(uVar6 << 0xc) + 0x20;
            if (uVar3 != 0) {
              iVar9 = LZCOUNT(uVar3);
            }
            iVar9 = -0x3fe - iVar9;
            uVar11 = uVar11 & 0x80000000;
                    /* Unresolved local var: bool is_shl@[???] */
          }
        }
        else {
          uVar3 = uVar11 >> 0x14;
          uVar11 = uVar11 & 0x800fffff;
          iVar9 = (uVar3 & 0x7ff) - 0x3fe;
        }
        iVar7 = iVar7 + n;
        dVar17 = (double)CONCAT44(uVar4,uVar12);
        dVar18 = (double)CONCAT44(uVar5,uVar2);
        if (iVar7 - iVar9 < 0x6b) {
          dVar13 = (double)ldexp__func_29(x,n);
        }
        else {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
          dVar13 = (double)((ulonglong)(uVar11 & 0x80000000 | 0x100000) << 0x20);
        }
                    /* Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 split@[???]
                       Unresolved local var: f64 p@[???]
                       Unresolved local var: f64 hb@[???]
                       Unresolved local var: f64 ha@[???]
                       Unresolved local var: f64 lb@[???]
                       Unresolved local var: f64 la@[???]
                       Unresolved local var: f64 q@[???] */
        dVar16 = dVar18 * 134217729.0 + (dVar18 - dVar18 * 134217729.0);
        dVar15 = dVar17 * 134217729.0 + (dVar17 - dVar17 * 134217729.0);
        dVar17 = (dVar17 - dVar15) * dVar16 + dVar15 * (dVar18 - dVar16);
                    /* Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 s@[???] */
        dVar13 = dVar15 * dVar16 + dVar17 + dVar13;
        if (dVar13 == 0.0) {
          fVar14 = ldexp__func_29(0.0,n);
          in_f4_5 = (f64)(dVar13 + (double)fVar14);
        }
        else {
                    /* Unresolved local var: compiler_rt.fma.dd sum@[???]
                       Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 s@[???] */
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: i32 e@[???] */
          uVar4 = (uint)((ulonglong)dVar13 >> 0x20) & 0x7fffffff;
          uVar5 = uVar4 >> 0x14;
          iVar9 = SUB84(dVar13,0);
          if (uVar5 == 0x7ff) {
            bVar1 = 0x7ff00000 < uVar4;
            if (uVar4 == 0x7ff00000) {
              bVar1 = iVar9 != 0;
            }
            iVar9 = 0x7fffffff;
            if (bVar1) {
              iVar9 = -0x80000000;
            }
          }
          else if (uVar5 == 0) {
            if (iVar9 == 0 && ((ulonglong)dVar13 & 0x7fffffff00000000) == 0) {
              iVar9 = -0x80000000;
            }
            else {
              iVar9 = LZCOUNT(iVar9) + 0x20;
              if (((ulonglong)dVar13 & 0x7fffffff00000000) != 0) {
                iVar9 = LZCOUNT(uVar4);
              }
              iVar9 = -0x3f3 - iVar9;
            }
          }
          else {
            iVar9 = uVar5 - 0x3ff;
          }
          if (iVar9 + iVar7 < -0x3fe) {
            in_f4_5 = add_and_denorm(0.0,(f64)dVar17,unaff_f20);
          }
          else {
            in_f4_5 = ldexp__func_29(0.0,n);
          }
        }
      }
    }
  }
  else {
    in_f4_5 = (f64)(in_f0_1 * in_f2_3 + (double)in_f4_5);
  }
  return in_f4_5;
}

