
void __mulsc3(f32 lhs_real,f32 lhs_imag,f32 rhs_real,f32 rhs_imag)

{
  bool bVar1;
  float *pfVar2;
  float *in_a0;
  float in_a1;
  float fVar3;
  float fVar4;
  float fVar5;
  uint uVar6;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  float in_stack_00000010;
  float fStack_10;
  float local_c;
  
  pfVar2 = &local_c;
                    /* Unresolved local var: f32 b@[???]
                       Unresolved local var: f32 d@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 bc@[???]
                       Unresolved local var: f32 bd@[???]
                       Unresolved local var: f32 ad@[???]
                       Unresolved local var: compiler_rt.Complex(f32) z@[???]
                       Unresolved local var: f32 a@[???]
                       Unresolved local var: f32 ac@[???]
                       Unresolved local var: f32 zero@[???]
                       Unresolved local var: f32 one@[???] */
  fVar9 = (float)rhs_real * in_stack_00000010;
  fVar10 = in_a1 * in_stack_00000010;
  fVar8 = in_a1 * (float)rhs_imag - fVar9;
  fVar7 = (float)rhs_real * (float)rhs_imag + fVar10;
  if ((!NAN(fVar8)) || (!NAN(fVar7))) goto LAB_00061f70;
                    /* Unresolved local var: bool recalc@[???] */
  uVar6 = 0x3f800000;
  fVar5 = (float)rhs_imag;
  if (ABS(in_a1) == INFINITY) {
LAB_00061e4c:
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
    bVar1 = true;
    fVar4 = (float)(uVar6 | (uint)in_a1 & 0x80000000);
    uVar6 = 0;
    if (ABS((float)rhs_real) == INFINITY) {
      uVar6 = 0x3f800000;
    }
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
    if (NAN((float)rhs_imag)) {
      fVar5 = (float)((uint)rhs_imag & 0x80000000);
    }
    fVar3 = (float)(uVar6 | (uint)rhs_real & 0x80000000);
    if (NAN(in_stack_00000010)) {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      in_stack_00000010 = (float)((uint)in_stack_00000010 & 0x80000000);
    }
  }
  else {
                    /* Unresolved local var: u32 remove_sign@[???] */
    bVar1 = false;
    if (ABS((float)rhs_real) == INFINITY) {
      uVar6 = 0;
      goto LAB_00061e4c;
    }
    fVar4 = in_a1;
    fVar3 = (float)rhs_real;
  }
                    /* Unresolved local var: u32 remove_sign@[???] */
  uVar6 = 0x3f800000;
  if (ABS(fVar5) == INFINITY) {
LAB_00061ef8:
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
    fVar5 = (float)(uVar6 | (uint)fVar5 & 0x80000000);
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
    if (NAN(fVar4)) {
      fVar4 = (float)((uint)fVar4 & 0x80000000);
    }
    uVar6 = 0;
    if (ABS(in_stack_00000010) == INFINITY) {
      uVar6 = 0x3f800000;
    }
    in_stack_00000010 = (float)(uVar6 | (uint)in_stack_00000010 & 0x80000000);
    if (NAN(fVar3)) {
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
      fVar3 = (float)((uint)fVar3 & 0x80000000);
    }
  }
  else {
                    /* Unresolved local var: u32 remove_sign@[???] */
    if (ABS(in_stack_00000010) == INFINITY) {
      uVar6 = 0;
      goto LAB_00061ef8;
    }
    if (!bVar1) {
      if ((((ABS((float)rhs_real * (float)rhs_imag) != INFINITY) && (ABS(fVar10) != INFINITY)) &&
          (ABS(in_a1 * (float)rhs_imag) != INFINITY)) && (ABS(fVar9) != INFINITY))
      goto LAB_00061f70;
      if (NAN(fVar5)) {
        fVar5 = (float)((uint)fVar5 & 0x80000000);
      }
      if (NAN(fVar3)) {
        fVar3 = (float)((uint)fVar3 & 0x80000000);
      }
      if (NAN(fVar4)) {
        fVar4 = (float)((uint)fVar4 & 0x80000000);
      }
      if (NAN(in_stack_00000010)) {
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
        in_stack_00000010 = (float)((uint)in_stack_00000010 & 0x80000000);
      }
    }
  }
  fVar7 = (fVar3 * fVar5 + fVar4 * in_stack_00000010) * INFINITY;
  fVar8 = (fVar4 * fVar5 - fVar3 * in_stack_00000010) * INFINITY;
  pfVar2 = &fStack_10;
LAB_00061f70:
  in_a0[1] = fVar7;
  *pfVar2 = fVar7;
  *in_a0 = fVar8;
  return;
}

