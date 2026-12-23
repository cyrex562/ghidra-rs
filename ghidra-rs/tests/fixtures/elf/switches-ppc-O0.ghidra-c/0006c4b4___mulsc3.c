
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Unknown calling convention */

compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi
__mulsc3(f32 lhs_real,f32 lhs_imag,f32 rhs_real,f32 rhs_imag)

{
  double dVar1;
  float fVar2;
  bool bVar3;
  float *pfVar4;
  undefined *in__r4;
  float *pfVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  undefined4 in_f1;
  double dVar9;
  undefined4 in_f2;
  double dVar10;
  undefined4 in_f3;
  undefined4 in_f4;
  double dVar11;
  double dVar12;
  double dVar13;
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar14;
  float local_c;
  float afStack_8 [2];
  
  dVar11 = (double)CONCAT44(rhs_imag,in_f4);
  dVar7 = (double)CONCAT44(rhs_real,in_f3);
  dVar10 = (double)CONCAT44(lhs_imag,in_f2);
  dVar9 = (double)CONCAT44(lhs_real,in_f1);
                    /* Unresolved local var: f32 ac@[???]
                       Unresolved local var: f32 bd@[???]
                       Unresolved local var: f32 ad@[???]
                       Unresolved local var: f32 bc@[???]
                       Unresolved local var: f32 zero@[???]
                       Unresolved local var: f32 one@[???]
                       Unresolved local var: compiler_rt.Complex(f32) z@[???]
                       Unresolved local var: f32 a@[???]
                       Unresolved local var: f32 b@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 d@[???] */
  dVar6 = dVar9 * dVar7;
  dVar12 = dVar10 * dVar11;
  dVar8 = dVar9 * dVar11;
  dVar1 = dVar10 * dVar7;
  pfVar4 = afStack_8;
  fVar2 = (float)dVar1 + (float)dVar8;
  if ((!NAN((float)dVar6 - (float)dVar12)) || (!NAN(fVar2))) goto LAB_0006c708;
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u32 remove_sign@[???] */
  if (ABS((float)dVar9) == INFINITY) {
    dVar13 = 1.0;
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
joined_r0x0006c554:
    if (((uint)(float)dVar9 & 0x80000000) == 0) {
      dVar9 = ABS(dVar13);
    }
    else {
      dVar9 = (double)((ulonglong)dVar13 | 0x8000000000000000);
    }
                    /* Unresolved local var: u32 remove_sign@[???] */
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
    if (((uint)(float)dVar10 & 0x80000000) == 0) {
      dVar10 = ABS((double)*(float *)(&DAT_000112a8 +
                                     ((uint)((ulonglong)
                                             LZCOUNT((uint)ABS((float)dVar10) ^ 0x7f800000) >> 3) &
                                     4)));
      if (((uint)(float)dVar7 & 0x80000000) == 0) goto LAB_0006c5c4;
LAB_0006c59c:
      pfVar5 = (float *)&DAT_00010264;
    }
    else {
      dVar10 = (double)((ulonglong)
                        (double)*(float *)(&DAT_000112a8 +
                                          ((uint)((ulonglong)
                                                  LZCOUNT((uint)ABS((float)dVar10) ^ 0x7f800000) >>
                                                 3) & 4)) | 0x8000000000000000);
      if (((uint)(float)dVar7 & 0x80000000) != 0) goto LAB_0006c59c;
LAB_0006c5c4:
      pfVar5 = (float *)&DAT_0001024c;
    }
    if (NAN(dVar7)) {
      dVar7 = (double)*pfVar5;
    }
    in__r4 = (undefined *)0x1;
    if (NAN(dVar11)) {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      if (((uint)(float)dVar11 & 0x80000000) == 0) {
        pfVar5 = (float *)&DAT_0001024c;
      }
      else {
        pfVar5 = (float *)&DAT_00010264;
      }
      dVar11 = (double)*pfVar5;
    }
  }
  else {
                    /* Unresolved local var: u32 remove_sign@[???] */
    in__r4 = (undefined *)0x0;
    if (ABS((float)dVar10) == INFINITY) {
      dVar13 = 0.0;
      goto joined_r0x0006c554;
    }
  }
                    /* Unresolved local var: u32 remove_sign@[???] */
  if (ABS((float)dVar7) == INFINITY) {
    dVar6 = 1.0;
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
joined_r0x0006c648:
    if (((uint)(float)dVar7 & 0x80000000) == 0) {
      dVar7 = ABS(dVar6);
    }
    else {
      dVar7 = (double)((ulonglong)dVar6 | 0x8000000000000000);
    }
                    /* Unresolved local var: u32 remove_sign@[???] */
    in__r4 = &DAT_000112a8;
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
    if (((uint)(float)dVar11 & 0x80000000) == 0) {
      dVar11 = ABS((double)*(float *)(&DAT_000112a8 +
                                     ((uint)((ulonglong)
                                             LZCOUNT((uint)ABS((float)dVar11) ^ 0x7f800000) >> 3) &
                                     4)));
      if (((uint)(float)dVar9 & 0x80000000) == 0) goto LAB_0006c6bc;
LAB_0006c690:
      pfVar4 = (float *)&DAT_00010264;
      if (NAN(dVar9)) {
LAB_0006c6a0:
        dVar9 = (double)*pfVar4;
      }
    }
    else {
      dVar11 = (double)((ulonglong)
                        (double)*(float *)(&DAT_000112a8 +
                                          ((uint)((ulonglong)
                                                  LZCOUNT((uint)ABS((float)dVar11) ^ 0x7f800000) >>
                                                 3) & 4)) | 0x8000000000000000);
      if (((uint)(float)dVar9 & 0x80000000) != 0) goto LAB_0006c690;
LAB_0006c6bc:
      pfVar4 = (float *)&DAT_0001024c;
      if (NAN(dVar9)) goto LAB_0006c6a0;
    }
    dVar12 = dVar9;
    if (NAN(dVar10)) {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
      if (((uint)(float)dVar10 & 0x80000000) == 0) {
        dVar10 = 0.0;
      }
      else {
        dVar10 = -0.0;
      }
    }
  }
  else {
                    /* Unresolved local var: u32 remove_sign@[???] */
    if (ABS((float)dVar11) == INFINITY) {
      dVar6 = 0.0;
      goto joined_r0x0006c648;
    }
    if (in__r4 == (undefined *)0x0) {
                    /* Unresolved local var: u32 remove_sign@[???] */
      if ((((ABS((float)dVar1) != INFINITY) && (ABS((float)dVar8) != INFINITY)) &&
          (ABS((float)dVar6) != INFINITY)) &&
         (bVar3 = ABS((float)dVar12) == INFINITY, in__r4 = (undefined *)(uint)bVar3, !bVar3))
      goto LAB_0006c708;
      in__r4 = (undefined *)0x10000;
      dVar8 = -0.0;
      dVar6 = 0.0;
      dVar12 = dVar8;
      if (((uint)(float)dVar9 & 0x80000000) == 0) {
        dVar12 = dVar6;
      }
      if (!NAN(dVar9)) {
        dVar12 = dVar9;
      }
      dVar1 = dVar6;
      if (((uint)(float)dVar10 & 0x80000000) != 0) {
        dVar1 = dVar8;
      }
      if (!NAN(dVar10)) {
        dVar1 = dVar10;
      }
      dVar10 = dVar1;
      if (((uint)(float)dVar7 & 0x80000000) != 0) {
        dVar6 = dVar8;
      }
      if (!NAN(dVar7)) {
        dVar6 = dVar7;
      }
      dVar7 = dVar6;
      if (NAN(dVar11)) {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
        if (((uint)(float)dVar11 & 0x80000000) == 0) {
          pfVar4 = (float *)&DAT_0001024c;
        }
        else {
          pfVar4 = (float *)&DAT_00010264;
        }
        dVar11 = (double)*pfVar4;
      }
    }
    else {
      dVar12 = dVar9;
    }
  }
  fVar2 = ((float)(dVar10 * dVar7) + (float)(dVar12 * dVar11)) * INFINITY;
  pfVar4 = &local_c;
LAB_0006c708:
  *pfVar4 = fVar2;
  cVar14.real = (f32)pfVar4;
  cVar14.imag = (f32)in__r4;
  return cVar14;
}

