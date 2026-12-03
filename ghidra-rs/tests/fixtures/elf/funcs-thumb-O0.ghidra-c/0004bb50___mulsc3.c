
compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi
__mulsc3(f32 lhs_real,f32 lhs_imag,f32 rhs_real,f32 rhs_imag)

{
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar1;
  f32 *pfVar2;
  uint uVar3;
  bool bVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  f32 fVar7;
  float fVar8;
  f32 fVar9;
  ulonglong uVar10;
  undefined8 uVar11;
  float fVar12;
  undefined8 in_d4;
  undefined8 uVar13;
  undefined8 in_d5;
  ulonglong uVar14;
  ulonglong uVar15;
  undefined8 unaff_d8;
  undefined4 uVar16;
  undefined8 unaff_d9;
  undefined8 uVar17;
  f32 local_28;
  f32 fStack_24;
  
  uVar6 = CONCAT44(rhs_imag,rhs_real);
  uVar5 = CONCAT44(lhs_imag,lhs_real);
  uVar13 = CONCAT44((int)((ulonglong)in_d4 >> 0x20),rhs_imag);
  pfVar2 = &fStack_24;
  uVar14 = CONCAT44((int)((ulonglong)in_d5 >> 0x20),lhs_imag);
                    /* Unresolved local var: f32 ac@[???]
                       Unresolved local var: f32 ad@[???]
                       Unresolved local var: f32 bd@[???]
                       Unresolved local var: f32 a@[???]
                       Unresolved local var: f32 b@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 d@[???]
                       Unresolved local var: f32 bc@[???]
                       Unresolved local var: f32 zero@[???]
                       Unresolved local var: f32 one@[???]
                       Unresolved local var: compiler_rt.Complex(f32) z@[???] */
  fVar8 = (float)lhs_real * (float)rhs_imag;
  fVar9 = (f32)((float)lhs_real * (float)rhs_real - (float)lhs_imag * (float)rhs_imag);
  fVar7 = (f32)((float)lhs_imag * (float)rhs_real + fVar8);
  if (!NAN((float)fVar9) || (!NAN((float)fVar9) || !NAN((float)fVar7))) goto LAB_0004bca4;
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u32 remove_sign@[???] */
  uVar16 = (undefined4)((ulonglong)unaff_d9 >> 0x20);
  uVar11 = CONCAT44(uVar16,0x3f800000);
  if (ABS((float)lhs_real) == INFINITY) {
LAB_0004bbd0:
    uVar16 = (undefined4)((ulonglong)unaff_d8 >> 0x20);
    unaff_d8 = CONCAT44(uVar16,DAT_0004bd8c);
                    /* Unresolved local var: u32 remove_sign@[???] */
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
    uVar17 = VectorBitwiseSelect(0x8000000080000000,uVar6,unaff_d8);
    uVar5 = VectorBitwiseInsertIfFalse(uVar5,uVar11,0x8000000080000000);
    if (NAN((float)rhs_real)) {
      uVar6 = CONCAT44(rhs_imag,(int)uVar17);
    }
    bVar4 = true;
    uVar11 = unaff_d8;
    if (ABS((float)lhs_imag) == INFINITY) {
      uVar11 = CONCAT44(uVar16,0x3f800000);
    }
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
    uVar14 = VectorBitwiseInsertIfFalse(uVar14,uVar11,0x8000000080000000);
    if (NAN((float)rhs_imag)) {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      uVar13 = VectorBitwiseInsertIfFalse(uVar13,unaff_d8,0x8000000080000000);
    }
  }
  else {
                    /* Unresolved local var: u32 remove_sign@[???] */
    bVar4 = false;
    if (ABS((float)lhs_imag) == INFINITY) {
      uVar11 = CONCAT44(uVar16,DAT_0004bd8c);
      goto LAB_0004bbd0;
    }
  }
                    /* Unresolved local var: u32 remove_sign@[???] */
  uVar16 = (undefined4)((ulonglong)unaff_d8 >> 0x20);
  uVar11 = CONCAT44(uVar16,0x3f800000);
  fVar12 = (float)uVar13;
  if (ABS((float)uVar6) == INFINITY) {
LAB_0004bc40:
                    /* Unresolved local var: u32 remove_sign@[???] */
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
    uVar10 = VectorBitwiseSelect(0x8000000080000000,uVar5,CONCAT44(fVar8,DAT_0004bd8c));
    uVar6 = VectorBitwiseInsertIfFalse(uVar6,uVar11,0x8000000080000000);
    if (NAN((float)uVar5)) {
      uVar5 = uVar10 & 0xffffffff;
    }
    uVar11 = CONCAT44(fVar8,DAT_0004bd8c);
    if (ABS(fVar12) == INFINITY) {
      uVar11 = CONCAT44(fVar8,0x3f800000);
    }
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
    uVar13 = VectorBitwiseInsertIfFalse(uVar13,uVar11,0x8000000080000000);
    if (NAN((float)uVar14)) {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      uVar14 = VectorBitwiseInsertIfFalse(uVar14,CONCAT44(fVar8,DAT_0004bd8c),0x8000000080000000);
    }
  }
  else {
                    /* Unresolved local var: u32 remove_sign@[???] */
    if (ABS(fVar12) == INFINITY) {
      uVar11 = CONCAT44(uVar16,DAT_0004bd8c);
      goto LAB_0004bc40;
    }
    if (!bVar4) {
      if (ABS((float)lhs_imag * (float)rhs_real) != INFINITY) {
        uVar3 = (uint)(ABS(fVar8) == INFINITY);
        bVar4 = uVar3 == 0;
        if (bVar4) {
          uVar3 = LZCOUNT((int)ABS((float)lhs_real * (float)rhs_real) + -0x7f800000);
        }
        if ((bVar4 && uVar3 >> 5 == 0) && (ABS((float)lhs_imag * (float)rhs_imag) != INFINITY))
        goto LAB_0004bca4;
      }
      uVar10 = VectorBitwiseSelect(0x8000000080000000,uVar6,CONCAT44(fVar8,DAT_0004bd8c));
      uVar15 = VectorBitwiseSelect(0x8000000080000000,uVar14,CONCAT44(fVar8,DAT_0004bd8c));
      if (NAN((float)uVar6)) {
        uVar6 = uVar10 & 0xffffffff;
      }
      uVar10 = VectorBitwiseSelect(0x8000000080000000,uVar5,CONCAT44(fVar8,DAT_0004bd8c));
      if (NAN((float)uVar14)) {
        uVar14 = uVar15 & 0xffffffff;
      }
      if (NAN((float)uVar5)) {
        uVar5 = uVar10 & 0xffffffff;
      }
      if (NAN(fVar12)) {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
        uVar13 = VectorBitwiseInsertIfFalse(uVar13,CONCAT44(fVar8,DAT_0004bd8c),0x8000000080000000);
      }
    }
  }
  fVar7 = (f32)(((float)uVar5 * (float)uVar13 + (float)uVar14 * (float)uVar6) * DAT_0004bd90);
  fVar9 = (f32)(((float)uVar5 * (float)uVar6 - (float)uVar14 * (float)uVar13) * DAT_0004bd90);
  pfVar2 = &local_28;
LAB_0004bca4:
  *pfVar2 = fVar7;
  cVar1.imag = fVar7;
  cVar1.real = fVar9;
  return cVar1;
}

