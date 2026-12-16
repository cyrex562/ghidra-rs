
/* WARNING: Unknown calling convention */

compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi
__divsc3(f32 lhs_real,f32 lhs_imag,f32 rhs_real,f32 rhs_imag)

{
  float fVar1;
  int iVar2;
  float *pfVar3;
  float x;
  ulonglong uVar4;
  double dVar5;
  undefined4 in_f1;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  undefined4 in_f2;
  double dVar10;
  undefined4 in_f3;
  undefined4 in_f4;
  double dVar11;
  compiler_rt_complexAbi_f32_compiler_rt_hardFloatAbi_f32___Abi cVar12;
  float local_48;
  float afStack_44 [17];
  
  dVar7 = (double)CONCAT44(rhs_imag,in_f4);
  dVar9 = (double)CONCAT44(rhs_real,in_f3);
  dVar10 = (double)CONCAT44(lhs_imag,in_f2);
  dVar5 = (double)CONCAT44(lhs_real,in_f1);
                    /* Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 d@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f32 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f32) result@[???] */
  dVar6 = ABS(dVar9);
  fmaxf((f32)((ulonglong)dVar6 >> 0x20),(f32)((ulonglong)ABS(dVar7) >> 0x20));
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???] */
  fVar1 = (float)dVar6;
  x = (float)((uint)fVar1 >> 0x17);
  uVar4 = (ulonglong)(uint)x;
  if (uVar4 == 0xff) {
    x = INFINITY;
    uVar4 = 0xffffffff80000000;
    if ((uint)fVar1 < 0x7f800001) {
      uVar4 = 0x7fffffff;
    }
LAB_000694a4:
    iVar2 = 0;
    if (1 < (uVar4 + 0x80000001 & 0xffffffff)) {
      iVar2 = -(int)uVar4;
      ldexp__func_83(iVar2,(f32)x);
      ldexp__func_83(iVar2,(f32)x);
      iVar2 = (int)uVar4;
    }
  }
  else {
    if (uVar4 != 0) {
      uVar4 = uVar4 - 0x7f;
      goto LAB_000694a4;
    }
    if (fVar1 != 0.0) {
      uVar4 = -LZCOUNT(fVar1) - 0x76;
      goto LAB_000694a4;
    }
    iVar2 = 0;
    uVar4 = 0xffffffff80000000;
  }
  dVar11 = (double)((float)(dVar9 * dVar9) + (float)(dVar7 * dVar7));
  dVar6 = (double)(float)((double)((float)(dVar5 * dVar9) + (float)(dVar10 * dVar7)) / dVar11);
  ldexp__func_83(-iVar2,(f32)x);
  dVar8 = (double)(float)((double)((float)(dVar10 * dVar9) - (float)(dVar5 * dVar7)) / dVar11);
  ldexp__func_83(-iVar2,(f32)x);
  pfVar3 = afStack_44;
  if ((!NAN(dVar6)) || (!NAN(dVar8))) goto LAB_00069768;
  x = 9.18355e-41;
                    /* Unresolved local var: f32 zero@[???]
                       Unresolved local var: f32 one@[???] */
  if ((dVar11 != 0.0) || ((NAN(dVar5) && (NAN(dVar10))))) {
                    /* Unresolved local var: u32 remove_sign@[???] */
    if ((ABS((float)dVar5) == INFINITY) || (ABS((float)dVar10) == INFINITY)) {
                    /* Unresolved local var: u32 remove_sign@[???] */
      if (((uint)(float)dVar9 >> 0x17 & 0xff) < 0xff) {
                    /* Unresolved local var: u32 remove_sign@[???] */
        if (((uint)(float)dVar7 >> 0x17 & 0xff) < 0xff) {
                    /* Unresolved local var: f32 boxed_a@[???]
                       Unresolved local var: f32 boxed_b@[???] */
          dVar6 = 1.0;
          if (ABS((float)dVar5) != INFINITY) {
            dVar6 = 0.0;
          }
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
          if (((uint)(float)dVar5 & 0x80000000) == 0) {
            dVar6 = ABS(dVar6);
          }
          else {
            dVar6 = (double)((ulonglong)dVar6 | 0x8000000000000000);
          }
          x = (float)((uint)ABS((float)dVar10) ^ 0x7f800000);
          dVar5 = 1.0;
          if (x != 0.0) {
            dVar5 = 0.0;
          }
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
          if (((uint)(float)dVar10 & 0x80000000) == 0) {
            dVar5 = ABS(dVar5);
          }
          else {
            dVar5 = (double)((ulonglong)dVar5 | 0x8000000000000000);
          }
          dVar8 = (double)(((float)(dVar5 * dVar9) - (float)(dVar6 * dVar7)) * INFINITY);
          goto LAB_00069764;
        }
      }
    }
    x = (float)ABS(dVar5);
    if (((uVar4 & 0xffffffff) != 0x7fffffff) || (x = (float)((uint)x >> 0x17), 0xfe < (uint)x))
    goto LAB_00069768;
    x = (float)((uint)(float)ABS(dVar10) >> 0x17);
    if (0xfe < (uint)x) goto LAB_00069768;
                    /* Unresolved local var: f32 boxed_c@[???]
                       Unresolved local var: f32 boxed_d@[???]
                       Unresolved local var: u32 remove_sign@[???] */
    dVar6 = 1.0;
    if (ABS((float)dVar9) != INFINITY) {
      dVar6 = 0.0;
    }
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
    if (((uint)(float)dVar9 & 0x80000000) == 0) {
      dVar6 = ABS(dVar6);
    }
    else {
      dVar6 = (double)((ulonglong)dVar6 | 0x8000000000000000);
    }
                    /* Unresolved local var: u32 remove_sign@[???] */
    x = (float)((uint)ABS((float)dVar7) ^ 0x7f800000);
    dVar9 = 1.0;
    if (x != 0.0) {
      dVar9 = 0.0;
    }
                    /* Unresolved local var: u32 sign_bit_mask@[???] */
    if (((uint)(float)dVar7 & 0x80000000) == 0) {
      dVar9 = ABS(dVar9);
    }
    else {
      dVar9 = (double)((ulonglong)dVar9 | 0x8000000000000000);
    }
    dVar8 = (double)(((float)(dVar10 * dVar6) - (float)(dVar5 * dVar9)) * 0.0);
  }
  else {
                    /* Unresolved local var: u32 sign_bit_mask@[???]
                       Unresolved local var: u32 sgn@[???] */
    if (((uint)(float)dVar9 & 0x80000000) == 0) {
      pfVar3 = (float *)&DAT_000102f0;
    }
    else {
      pfVar3 = (float *)&DAT_000101dc;
    }
    dVar8 = (double)(float)(dVar10 * (double)*pfVar3);
  }
LAB_00069764:
  pfVar3 = &local_48;
LAB_00069768:
  *pfVar3 = (float)dVar8;
  cVar12.real = (f32)pfVar3;
  cVar12.imag = (f32)x;
  return cVar12;
}

