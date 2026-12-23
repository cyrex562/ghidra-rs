
float FUN_1001b980(void)

{
  int iVar1;
  float *pfVar2;
  uint uVar3;
  int iVar4;
  float fVar5;
  float fVar6;
  undefined8 in_d0;
  float fVar7;
  undefined4 extraout_s1;
  undefined4 extraout_s1_00;
  undefined8 in_d1;
  uint extraout_s3;
  undefined8 uVar8;
  longlong lVar9;
  undefined8 uVar10;
  longlong lVar11;
  float fVar12;
  float fVar13;
  undefined8 unaff_d9;
  float fVar14;
  undefined8 unaff_d12;
  float fStack_48;
  float local_44 [13];
  
  fVar7 = (float)((ulonglong)in_d0 >> 0x20);
  fVar5 = (float)((ulonglong)in_d1 >> 0x20);
  uVar8 = CONCAT44((int)((ulonglong)unaff_d9 >> 0x20),fVar5);
  fVar5 = FUN_10015400(ABS((float)in_d1),ABS(fVar5));
  uVar3 = (uint)fVar5 >> 0x17;
  if (uVar3 == 0xff) {
    iVar4 = 0x7fffffff;
    if (0x7f800000 < (uint)fVar5) {
      iVar4 = -0x80000000;
    }
    iVar1 = iVar4;
    if (1 < iVar4 + 0x80000001U) goto LAB_1001b9f8;
LAB_1001b9e6:
    iVar1 = 0;
  }
  else if (uVar3 == 0) {
    if (fVar5 != 0.0) {
      iVar4 = -LZCOUNT(fVar5) + -0x76;
      uVar3 = -LZCOUNT(fVar5) + 0x7fffff8b;
      goto joined_r0x1001b9f6;
    }
    iVar1 = 0;
    iVar4 = -0x80000000;
  }
  else {
    iVar4 = uVar3 - 0x7f;
    uVar3 = uVar3 + 0x7fffff82;
joined_r0x1001b9f6:
    iVar1 = iVar4;
    if (uVar3 < 2) goto LAB_1001b9e6;
LAB_1001b9f8:
    uVar3 = FUN_10018a38(-iVar1);
    in_d1 = CONCAT44(extraout_s1,uVar3);
    uVar3 = FUN_10018a38(-iVar1);
    uVar8 = CONCAT44(extraout_s1_00,uVar3);
    iVar4 = iVar1;
  }
  fVar13 = (float)uVar8;
  fVar14 = (float)in_d1;
  fVar5 = (float)FUN_10018a38(-iVar1);
  fVar6 = (float)FUN_10018a38(-iVar1);
  pfVar2 = local_44;
  if (!NAN(fVar5) || !NAN(fVar6)) goto LAB_1001ba6c;
  fVar12 = (float)in_d0;
  if ((fVar13 * fVar13 + fVar14 * fVar14 != 0.0) || (NAN(fVar12) && (NAN(fVar12) && NAN(fVar7)))) {
    if (((ABS(fVar12) == INFINITY) || (ABS(fVar7) == INFINITY)) &&
       (((uint)ABS(fVar14) >> 0x17 < 0xff && ((uint)ABS(fVar13) >> 0x17 < 0xff)))) {
      lVar9 = (ulonglong)extraout_s3 << 0x20;
      lVar11 = lVar9;
      if (ABS(fVar7) == INFINITY) {
        lVar11 = CONCAT44(extraout_s3,0x3f800000);
      }
      if (ABS(fVar12) == INFINITY) {
        lVar9 = CONCAT44(extraout_s3,0x3f800000);
      }
      uVar8 = VectorBitwiseSelect(0x8000000080000000,
                                  CONCAT44((int)((ulonglong)unaff_d12 >> 0x20),fVar7),lVar11);
      uVar10 = VectorBitwiseInsertIfTrue(lVar9,in_d0,0x8000000080000000);
      fVar6 = ((float)uVar8 * fVar14 - (float)uVar10 * fVar13) * INFINITY;
      fVar5 = ((float)uVar10 * fVar14 - (float)uVar8 * fVar13) * INFINITY;
    }
    else {
      pfVar2 = local_44;
      if (iVar4 != 0x7fffffff) goto LAB_1001ba6c;
      uVar3 = (uint)ABS(fVar12) >> 0x17;
      if (uVar3 < 0xff) {
        uVar3 = (uint)ABS(fVar7) >> 0x17;
      }
      if (0xfe < uVar3) goto LAB_1001ba6c;
      lVar9 = (ulonglong)extraout_s3 << 0x20;
      lVar11 = lVar9;
      if (ABS(fVar14) == INFINITY) {
        lVar11 = CONCAT44(extraout_s3,0x3f800000);
      }
      if (ABS(fVar13) == INFINITY) {
        lVar9 = CONCAT44(extraout_s3,0x3f800000);
      }
      uVar10 = VectorBitwiseSelect(0x8000000080000000,in_d1,lVar11);
      uVar8 = VectorBitwiseSelect(0x8000000080000000,uVar8,lVar9);
      fVar6 = (fVar7 * (float)uVar10 - fVar12 * (float)uVar8) * 0.0;
      fVar5 = (fVar7 * (float)uVar8 + fVar12 * (float)uVar10) * 0.0;
    }
  }
  else {
    uVar8 = VectorBitwiseSelect(0x8000000080000000,in_d1,CONCAT44(fVar6,0x7f800000));
    fVar6 = fVar7 * (float)uVar8;
    fVar5 = fVar12 * (float)uVar8;
  }
  pfVar2 = &fStack_48;
LAB_1001ba6c:
  *pfVar2 = fVar6;
  return fVar5;
}

