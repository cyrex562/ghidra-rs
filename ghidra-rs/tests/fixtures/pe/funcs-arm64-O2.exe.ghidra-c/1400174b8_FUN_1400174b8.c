
void FUN_1400174b8(float param_1,float param_2,float param_3,undefined1 param_4 [16])

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  float *pfVar5;
  float fVar6;
  ulonglong uVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  float fVar10;
  float fVar12;
  undefined8 uVar11;
  float fVar13;
  float fStack_8;
  float local_4;
  
  fVar6 = param_4._0_4_;
  fVar10 = ABS(param_3);
  if (ABS(param_3) <= ABS(fVar6)) {
    fVar10 = ABS(fVar6);
  }
  uVar1 = (uint)fVar10 >> 0x17;
  if (uVar1 == 0xff) {
    iVar3 = -0x80000000;
    if ((uint)fVar10 < 0x7f800001) {
      iVar3 = 0x7fffffff;
    }
    if (1 < iVar3 + 0x80000001U) goto LAB_140017554;
LAB_140017538:
    iVar4 = 0;
  }
  else if (uVar1 == 0) {
    if (fVar10 != 0.0) {
      iVar3 = -(int)LZCOUNT(fVar10) + -0x76;
      uVar1 = -(int)LZCOUNT(fVar10) + 0x7fffff8b;
      goto joined_r0x000140017550;
    }
    iVar3 = -0x80000000;
    iVar4 = 0;
  }
  else {
    iVar3 = uVar1 - 0x7f;
    uVar1 = uVar1 + 0x7fffff82;
joined_r0x000140017550:
    if (uVar1 < 2) goto LAB_140017538;
LAB_140017554:
    auVar8 = FUN_140014dbc(ZEXT416((uint)param_3),-iVar3);
    param_3 = auVar8._0_4_;
    auVar8 = FUN_140014dbc(param_4,-iVar3);
    fVar6 = auVar8._0_4_;
    iVar4 = iVar3;
  }
  fVar13 = param_3 * param_3 + fVar6 * fVar6;
  auVar8 = FUN_140014dbc(ZEXT416((uint)((param_1 * param_3 + param_2 * fVar6) / fVar13)),-iVar4);
  auVar9 = FUN_140014dbc(ZEXT416((uint)((param_2 * param_3 - param_1 * fVar6) / fVar13)),-iVar4);
  fVar10 = auVar9._0_4_;
  bVar2 = false;
  if ((NAN(auVar8._0_4_)) && (bVar2 = true, !NAN(fVar10))) {
    bVar2 = false;
  }
  if (bVar2) {
    if ((fVar13 != 0.0) || ((NAN(param_1) && (NAN(param_2))))) {
      fVar13 = ABS(param_2);
      fVar12 = ABS(param_1);
      if (((fVar12 == INFINITY) || (fVar13 == INFINITY)) &&
         ((((uint)param_3 >> 0x17 & 0xff) < 0xff && (((uint)fVar6 >> 0x17 & 0xff) < 0xff)))) {
        uVar7 = NEON_fmov(0x3f800000,4);
        uVar7 = CONCAT44(param_1,param_2) ^
                (CONCAT44(param_1,param_2) ^
                CONCAT44(-(uint)(fVar12 == INFINITY),-(uint)(fVar13 == INFINITY)) & uVar7) &
                0x7fffffff7fffffff;
        uVar11 = NEON_rev64(uVar7,4);
        fVar10 = ((float)uVar7 * param_3 - (float)uVar11 * fVar6) * INFINITY;
      }
      else {
        pfVar5 = &local_4;
        if (((iVar3 != 0x7fffffff) || (0xfe < (uint)fVar12 >> 0x17)) ||
           (0xfe < (uint)fVar13 >> 0x17)) goto LAB_140017750;
        uVar7 = NEON_fmov(0x3f800000,4);
        uVar7 = CONCAT44(-(uint)(ABS(fVar6) == INFINITY),-(uint)(ABS(param_3) == INFINITY)) & uVar7;
        uVar7 = uVar7 ^ (uVar7 ^ CONCAT44(fVar6,param_3)) & 0x8000000080000000;
        uVar11 = NEON_rev64(uVar7,4);
        fVar10 = ((float)uVar7 * param_2 - (float)uVar11 * param_1) * 0.0;
      }
    }
    else {
      fVar10 = param_2 * (float)((uint)param_3 ^ ((uint)param_3 ^ 0x7f800000) & 0x7fffffff);
    }
    pfVar5 = &fStack_8;
  }
  else {
    pfVar5 = &local_4;
  }
LAB_140017750:
  *pfVar5 = fVar10;
  return;
}

