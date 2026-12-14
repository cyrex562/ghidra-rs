
void __muldc3(f64 lhs_real,f64 lhs_imag,f64 rhs_real,f64 rhs_imag)

{
  bool bVar1;
  double *pdVar2;
  double *in_a0;
  int in_a2;
  uint in_a3;
  uint uVar3;
  uint uVar5;
  uint uVar6;
  double dVar4;
  uint uVar8;
  double dVar7;
  uint uVar10;
  double dVar9;
  double dVar11;
  double dVar12;
  double dVar13;
  double dVar14;
  double dVar15;
  double in_stack_00000020;
  double dStack_30;
  double local_28;
  
  pdVar2 = &local_28;
  dVar14 = (double)CONCAT44(in_a3,in_a2);
                    /* Unresolved local var: f64 b@[???]
                       Unresolved local var: f64 d@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 zero@[???]
                       Unresolved local var: f64 one@[???]
                       Unresolved local var: f64 bd@[???]
                       Unresolved local var: f64 ad@[???]
                       Unresolved local var: compiler_rt.Complex(f64) z@[???]
                       Unresolved local var: f64 bc@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: f64 ac@[???] */
  dVar13 = (double)rhs_real * in_stack_00000020;
  dVar15 = dVar14 * in_stack_00000020;
  dVar11 = dVar14 * (double)rhs_imag - dVar13;
  dVar12 = (double)rhs_real * (double)rhs_imag + dVar15;
  if ((!NAN(dVar11)) || (!NAN(dVar12))) goto LAB_00061c48;
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u64 remove_sign@[???] */
  uVar3 = (uint)((ulonglong)rhs_real >> 0x20);
  uVar5 = 0x3ff00000;
  dVar9 = (double)rhs_imag;
  if (in_a2 == 0 && (in_a3 & 0x7fffffff) == 0x7ff00000) {
LAB_00061aac:
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
                    /* Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
    dVar4 = (double)((ulonglong)(uVar5 | in_a3 & 0x80000000) << 0x20);
    uVar5 = 0;
    if (SUB84(rhs_real,0) == 0 && (uVar3 & 0x7fffffff) == 0x7ff00000) {
      uVar5 = 0x3ff00000;
    }
    bVar1 = true;
    if (NAN((double)rhs_imag)) {
      dVar9 = (double)((ulonglong)((uint)((ulonglong)rhs_imag >> 0x20) & 0x80000000) << 0x20);
    }
    dVar7 = (double)((ulonglong)(uVar5 | uVar3 & 0x80000000) << 0x20);
    if (NAN(in_stack_00000020)) {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      in_stack_00000020 =
           (double)((ulonglong)((uint)((ulonglong)in_stack_00000020 >> 0x20) & 0x80000000) << 0x20);
    }
  }
  else {
                    /* Unresolved local var: u64 remove_sign@[???] */
    bVar1 = false;
    if (SUB84(rhs_real,0) == 0 && (uVar3 & 0x7fffffff) == 0x7ff00000) {
      uVar5 = 0;
      goto LAB_00061aac;
    }
    dVar4 = dVar14;
    dVar7 = (double)rhs_real;
  }
                    /* Unresolved local var: u64 remove_sign@[???] */
  uVar10 = (uint)((ulonglong)dVar9 >> 0x20);
  uVar3 = (uint)((ulonglong)in_stack_00000020 >> 0x20);
  uVar6 = (uint)((ulonglong)dVar4 >> 0x20);
  uVar8 = (uint)((ulonglong)dVar7 >> 0x20);
  uVar5 = 0x3ff00000;
  if (SUB84(dVar9,0) == 0 && (uVar10 & 0x7fffffff) == 0x7ff00000) {
LAB_00061bac:
                    /* Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 sign_bit_mask@[???] */
                    /* Unresolved local var: u64 sign_bit_mask@[???] */
    if (NAN(dVar4)) {
      dVar4 = (double)((ulonglong)(uVar6 & 0x80000000) << 0x20);
    }
    dVar9 = (double)((ulonglong)(uVar5 | uVar10 & 0x80000000) << 0x20);
    uVar5 = 0;
    if (SUB84(in_stack_00000020,0) == 0 && (uVar3 & 0x7fffffff) == 0x7ff00000) {
      uVar5 = 0x3ff00000;
    }
    in_stack_00000020 = (double)((ulonglong)(uVar5 | uVar3 & 0x80000000) << 0x20);
    if (NAN(dVar7)) {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      dVar7 = (double)((ulonglong)(uVar8 & 0x80000000) << 0x20);
    }
  }
  else {
                    /* Unresolved local var: u64 remove_sign@[???] */
    if (SUB84(in_stack_00000020,0) == 0 && (uVar3 & 0x7fffffff) == 0x7ff00000) {
      uVar5 = 0;
      goto LAB_00061bac;
    }
    if (!bVar1) {
      if ((((SUB84((double)rhs_real * (double)rhs_imag,0) != 0 ||
             ((uint)((ulonglong)((double)rhs_real * (double)rhs_imag) >> 0x20) & 0x7fffffff) !=
             0x7ff00000) &&
           (SUB84(dVar15,0) != 0 || ((uint)((ulonglong)dVar15 >> 0x20) & 0x7fffffff) != 0x7ff00000))
          && (SUB84(dVar14 * (double)rhs_imag,0) != 0 ||
              ((uint)((ulonglong)(dVar14 * (double)rhs_imag) >> 0x20) & 0x7fffffff) != 0x7ff00000))
         && (SUB84(dVar13,0) != 0 || ((uint)((ulonglong)dVar13 >> 0x20) & 0x7fffffff) != 0x7ff00000)
         ) goto LAB_00061c48;
      if (NAN(dVar9)) {
        dVar9 = (double)((ulonglong)(uVar10 & 0x80000000) << 0x20);
      }
      if (NAN(dVar7)) {
        dVar7 = (double)((ulonglong)(uVar8 & 0x80000000) << 0x20);
      }
      if (NAN(dVar4)) {
        dVar4 = (double)((ulonglong)(uVar6 & 0x80000000) << 0x20);
      }
      if (NAN(in_stack_00000020)) {
                    /* Unresolved local var: u64 sign_bit_mask@[???] */
        in_stack_00000020 = (double)((ulonglong)(uVar3 & 0x80000000) << 0x20);
      }
    }
  }
  dVar12 = (dVar7 * dVar9 + dVar4 * in_stack_00000020) * INFINITY;
  dVar11 = (dVar4 * dVar9 - dVar7 * in_stack_00000020) * INFINITY;
  pdVar2 = &dStack_30;
LAB_00061c48:
  in_a0[1] = dVar12;
  *pdVar2 = dVar12;
  *in_a0 = dVar11;
  return;
}

