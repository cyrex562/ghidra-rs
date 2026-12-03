
compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi
__divsc3(f32 lhs_real,f32 lhs_imag,f32 rhs_real,f32 rhs_imag)

{
  int iVar1;
  f32 *pfVar2;
  uint uVar3;
  int iVar4;
  bool bVar5;
  f32 fVar6;
  f32 fVar7;
  undefined4 extraout_s1;
  undefined4 extraout_s1_00;
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar8;
  undefined4 extraout_s3;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  float fVar13;
  undefined8 unaff_d9;
  float fVar14;
  undefined8 unaff_d12;
  float fVar15;
  f32 fStack_48;
  f32 local_44;
  
  uVar9 = CONCAT44(rhs_imag,rhs_real);
                    /* Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 d@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f32 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f32) result@[???] */
  uVar10 = CONCAT44((int)((ulonglong)unaff_d9 >> 0x20),rhs_imag);
  fVar6 = fmaxf((f32)ABS((float)rhs_real),(f32)ABS((float)rhs_imag));
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???] */
  if ((uint)fVar6 >> 0x17 == 0xff) {
    iVar4 = 0x7fffffff;
    if (0x7f800000 < (uint)fVar6) {
      iVar4 = -0x80000000;
    }
    uVar3 = iVar4 + 0x80000001;
joined_r0x00049c44:
    iVar1 = 0;
    if (1 < uVar3) {
      fVar6 = ldexp__func_92(rhs_real,-iVar4);
      uVar9 = CONCAT44(extraout_s1,fVar6);
      fVar6 = ldexp__func_92(rhs_imag,-iVar4);
      uVar10 = CONCAT44(extraout_s1_00,fVar6);
      iVar1 = iVar4;
    }
  }
  else {
    uVar3 = (uint)fVar6 >> 0x17;
    if (uVar3 != 0) {
      iVar4 = uVar3 - 0x7f;
      uVar3 = uVar3 + 0x7fffff82;
      goto joined_r0x00049c44;
    }
    if (fVar6 != 0.0) {
      iVar4 = -LZCOUNT(fVar6) + -0x76;
      uVar3 = -LZCOUNT(fVar6) + 0x7fffff8b;
      goto joined_r0x00049c44;
    }
    iVar1 = 0;
    iVar4 = -0x80000000;
  }
  fVar13 = (float)uVar10;
  fVar14 = (float)uVar9;
  fVar15 = fVar13 * fVar13 + fVar14 * fVar14;
  fVar6 = ldexp__func_92((f32)(((float)lhs_imag * fVar13 + (float)lhs_real * fVar14) / fVar15),
                         -iVar1);
  fVar7 = ldexp__func_92((f32)(((float)lhs_imag * fVar14 - (float)lhs_real * fVar13) / fVar15),
                         -iVar1);
  pfVar2 = &local_44;
  if (!NAN((float)fVar6) || (!NAN((float)fVar6) || !NAN((float)fVar7))) goto LAB_00049cd0;
                    /* Unresolved local var: f32 zero@[???]
                       Unresolved local var: f32 one@[???] */
  if ((fVar15 != 0.0) || (NAN((float)lhs_real) && (NAN((float)lhs_real) && NAN((float)lhs_imag)))) {
                    /* Unresolved local var: u32 remove_sign@[???] */
                    /* Unresolved local var: u32 remove_sign@[???] */
                    /* Unresolved local var: u32 remove_sign@[???] */
    if (((ABS((float)lhs_real) == INFINITY) || (ABS((float)lhs_imag) == INFINITY)) &&
       (((uint)ABS(fVar14) < 0x7f800000 && ((uint)ABS(fVar13) < 0x7f800000)))) {
      uVar10 = CONCAT44(extraout_s3,DAT_00049e4c);
                    /* Unresolved local var: f32 boxed_b@[???]
                       Unresolved local var: f32 boxed_a@[???] */
      uVar9 = uVar10;
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      if (ABS((float)lhs_imag) == INFINITY) {
        uVar9 = CONCAT44(extraout_s3,0x3f800000);
      }
      if (ABS((float)lhs_real) == INFINITY) {
        uVar10 = CONCAT44(extraout_s3,0x3f800000);
      }
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      uVar9 = VectorBitwiseSelect(0x8000000080000000,
                                  CONCAT44((int)((ulonglong)unaff_d12 >> 0x20),lhs_imag),uVar9);
      uVar10 = VectorBitwiseInsertIfTrue(uVar10,CONCAT44(lhs_imag,lhs_real),0x8000000080000000);
      fVar7 = (f32)(((float)uVar9 * fVar14 - (float)uVar10 * fVar13) * DAT_00049e48);
      fVar6 = (f32)(((float)uVar10 * fVar14 - (float)uVar9 * fVar13) * DAT_00049e48);
    }
    else {
      if (iVar4 != 0x7fffffff) goto LAB_00049cd0;
      fVar15 = ABS((float)lhs_real);
      bVar5 = 0x7f7fffff < (uint)fVar15;
      if (!bVar5) {
        fVar15 = ABS((float)lhs_imag);
      }
      if (bVar5 || 0x7f7fffff < (uint)fVar15) goto LAB_00049cd0;
                    /* Unresolved local var: f32 boxed_c@[???]
                       Unresolved local var: f32 boxed_d@[???]
                       Unresolved local var: u32 remove_sign@[???] */
      uVar11 = CONCAT44(extraout_s3,DAT_00049e4c);
                    /* Unresolved local var: u32 remove_sign@[???] */
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      uVar12 = uVar11;
      if (ABS(fVar14) == INFINITY) {
        uVar12 = CONCAT44(extraout_s3,0x3f800000);
      }
      if (ABS(fVar13) == INFINITY) {
        uVar11 = CONCAT44(extraout_s3,0x3f800000);
      }
      uVar9 = VectorBitwiseSelect(0x8000000080000000,uVar9,uVar12);
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      uVar10 = VectorBitwiseSelect(0x8000000080000000,uVar10,uVar11);
      fVar7 = (f32)(((float)lhs_imag * (float)uVar9 - (float)lhs_real * (float)uVar10) *
                   DAT_00049e4c);
      fVar6 = (f32)(((float)lhs_imag * (float)uVar10 + (float)lhs_real * (float)uVar9) *
                   DAT_00049e4c);
    }
  }
  else {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
    uVar9 = VectorBitwiseSelect(0x8000000080000000,uVar9,CONCAT44(fVar7,DAT_00049e48));
    fVar7 = (f32)((float)lhs_imag * (float)uVar9);
    fVar6 = (f32)((float)lhs_real * (float)uVar9);
  }
  pfVar2 = &fStack_48;
LAB_00049cd0:
  *pfVar2 = fVar7;
  cVar8.imag = fVar7;
  cVar8.real = fVar6;
  return cVar8;
}

