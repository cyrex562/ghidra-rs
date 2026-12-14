
void __divsc3(f32 lhs_real,f32 lhs_imag,f32 rhs_real,f32 rhs_imag)

{
  float fVar1;
  float fVar2;
  f32 *pfVar3;
  uint uVar4;
  float *in_a0;
  float in_a1;
  int iVar5;
  f32 fVar6;
  f32 fVar7;
  f32 fVar8;
  float fVar9;
  f32 in_stack_00000010;
  f32 fStack_44;
  f32 local_40;
  
                    /* Unresolved local var: f32 d@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 b@[???]
                       Unresolved local var: f32 a@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f32 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f32) result@[???] */
  fVar7 = (f32)ABS((float)rhs_imag);
  fVar1 = in_a1;
  fVar6 = fmaxf(fVar7,(f32)ABS((float)in_stack_00000010));
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???] */
  uVar4 = (uint)fVar6 >> 0x17;
  fVar8 = rhs_real;
  fVar2 = in_a1;
  if (uVar4 == 0xff) {
    iVar5 = 0x7fffffff;
    if (0x7f800000 < (uint)fVar6) {
      iVar5 = -0x80000000;
    }
  }
  else if (uVar4 == 0) {
    if (fVar6 == 0.0) {
      iVar5 = -0x80000000;
      goto LAB_0005fb60;
    }
    iVar5 = -0x76 - LZCOUNT(fVar6);
  }
  else {
    iVar5 = uVar4 - 0x7f;
  }
  if (1 < iVar5 + 0x80000001U) {
    rhs_imag = ldexp__func_83(fVar7,(i32)fVar1);
    in_stack_00000010 = ldexp__func_83(fVar7,(i32)fVar1);
  }
LAB_0005fb60:
  fVar9 = (float)rhs_imag * (float)rhs_imag + (float)in_stack_00000010 * (float)in_stack_00000010;
  fVar6 = ldexp__func_83(fVar7,(i32)fVar1);
  fVar7 = ldexp__func_83(fVar7,(i32)fVar1);
  pfVar3 = &local_40;
  if ((NAN((float)fVar6)) && (NAN((float)fVar7))) {
                    /* Unresolved local var: f32 zero@[???]
                       Unresolved local var: f32 one@[???] */
    if ((fVar9 != 0.0) || ((NAN(fVar2) && (NAN((float)fVar8))))) {
                    /* Unresolved local var: u32 remove_sign@[???] */
                    /* Unresolved local var: u32 remove_sign@[???] */
                    /* Unresolved local var: u32 remove_sign@[???] */
      if ((((ABS(in_a1) == INFINITY) || (ABS((float)rhs_real) == INFINITY)) &&
          (((uint)rhs_imag & 0x7f800000) >> 0x17 < 0xff)) &&
         (((uint)in_stack_00000010 & 0x7f800000) >> 0x17 < 0xff)) {
                    /* Unresolved local var: f32 boxed_a@[???]
                       Unresolved local var: f32 boxed_b@[???] */
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
        uVar4 = 0;
        if (ABS(in_a1) == INFINITY) {
          uVar4 = 0x3f800000;
        }
        fVar1 = (float)(uVar4 | (uint)in_a1 & 0x80000000);
        pfVar3 = &fStack_44;
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
        uVar4 = 0;
        if (ABS((float)rhs_real) == INFINITY) {
          uVar4 = 0x3f800000;
        }
        fVar2 = (float)(uVar4 | (uint)rhs_real & 0x80000000);
        fVar7 = (f32)((fVar2 * (float)rhs_imag - fVar1 * (float)in_stack_00000010) * INFINITY);
        fVar6 = (f32)((fVar1 * (float)rhs_imag - fVar2 * (float)in_stack_00000010) * INFINITY);
      }
      else if (((iVar5 == 0x7fffffff) && ((uint)ABS(in_a1) >> 0x17 < 0xff)) &&
              ((uint)ABS((float)rhs_real) >> 0x17 < 0xff)) {
                    /* Unresolved local var: f32 boxed_d@[???]
                       Unresolved local var: f32 boxed_c@[???]
                       Unresolved local var: u32 remove_sign@[???] */
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
        uVar4 = 0;
        if (ABS((float)in_stack_00000010) == INFINITY) {
          uVar4 = 0x3f800000;
        }
        fVar1 = (float)(uVar4 | (uint)in_stack_00000010 & 0x80000000);
                    /* Unresolved local var: u32 remove_sign@[???] */
        pfVar3 = &fStack_44;
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
        uVar4 = 0;
        if (ABS((float)rhs_imag) == INFINITY) {
          uVar4 = 0x3f800000;
        }
        fVar9 = (float)(uVar4 | (uint)rhs_imag & 0x80000000);
        fVar7 = (f32)(((float)fVar8 * fVar9 - fVar2 * fVar1) * 0.0);
        fVar6 = (f32)((fVar2 * fVar9 + (float)fVar8 * fVar1) * 0.0);
      }
    }
    else {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      fVar1 = (float)((uint)rhs_imag & 0x80000000 | 0x7f800000);
      pfVar3 = &fStack_44;
      fVar7 = (f32)((float)fVar8 * fVar1);
      fVar6 = (f32)(fVar2 * fVar1);
    }
  }
  *pfVar3 = fVar7;
  in_a0[1] = (float)fVar7;
  *in_a0 = (float)fVar6;
  return;
}

