
float FUN_0041cb40(void)

{
  float *pfVar1;
  uint uVar2;
  bool bVar3;
  float fVar4;
  ulonglong in_d0;
  float fVar5;
  float fVar6;
  ulonglong in_d1;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  ulonglong uVar11;
  longlong lVar12;
  float fVar13;
  undefined8 in_d4;
  undefined8 uVar14;
  undefined8 in_d5;
  ulonglong uVar15;
  ulonglong uVar16;
  longlong unaff_d8;
  longlong lVar17;
  undefined8 unaff_d9;
  undefined8 uVar18;
  float local_28;
  float afStack_24 [7];
  
  fVar7 = (float)(in_d1 >> 0x20);
  uVar14 = CONCAT44((int)((ulonglong)in_d4 >> 0x20),fVar7);
  fVar5 = (float)(in_d0 >> 0x20);
  uVar15 = CONCAT44((int)((ulonglong)in_d5 >> 0x20),fVar5);
  fVar4 = (float)in_d0;
  fVar6 = (float)in_d1;
  fVar9 = fVar4 * fVar7;
  fVar10 = fVar4 * fVar6 - fVar5 * fVar7;
  fVar8 = fVar5 * fVar6 + fVar9;
  pfVar1 = afStack_24;
  if (!NAN(fVar10) || (!NAN(fVar10) || !NAN(fVar8))) goto LAB_0041cc80;
  uVar2 = (uint)((ulonglong)unaff_d9 >> 0x20);
  lVar17 = CONCAT44(uVar2,0x3f800000);
  if (ABS(fVar4) == INFINITY) {
LAB_0041cbaa:
    uVar2 = (uint)((ulonglong)unaff_d8 >> 0x20);
    unaff_d8 = (ulonglong)uVar2 << 0x20;
    uVar18 = VectorBitwiseSelect(0x8000000080000000,in_d1,unaff_d8);
    if (NAN(fVar6)) {
      in_d1 = CONCAT44(fVar7,(int)uVar18);
    }
    lVar12 = unaff_d8;
    if (ABS(fVar5) == INFINITY) {
      lVar12 = CONCAT44(uVar2,0x3f800000);
    }
    in_d0 = VectorBitwiseInsertIfFalse(in_d0,lVar17,0x8000000080000000);
    uVar15 = VectorBitwiseInsertIfFalse(uVar15,lVar12,0x8000000080000000);
    if (NAN(fVar7)) {
      uVar14 = VectorBitwiseInsertIfFalse(uVar14,unaff_d8,0x8000000080000000);
    }
    bVar3 = true;
  }
  else {
    if (ABS(fVar5) == INFINITY) {
      lVar17 = (ulonglong)uVar2 << 0x20;
      goto LAB_0041cbaa;
    }
    bVar3 = false;
  }
  uVar2 = (uint)((ulonglong)unaff_d8 >> 0x20);
  lVar17 = CONCAT44(uVar2,0x3f800000);
  fVar13 = (float)uVar14;
  if (ABS((float)in_d1) == INFINITY) {
LAB_0041cc1c:
    uVar11 = VectorBitwiseSelect(0x8000000080000000,in_d0,(ulonglong)(uint)fVar9 << 0x20);
    if (NAN((float)in_d0)) {
      in_d0 = uVar11 & 0xffffffff;
    }
    lVar12 = (ulonglong)(uint)fVar9 << 0x20;
    if (ABS(fVar13) == INFINITY) {
      lVar12 = CONCAT44(fVar9,0x3f800000);
    }
    in_d1 = VectorBitwiseInsertIfFalse(in_d1,lVar17,0x8000000080000000);
    uVar14 = VectorBitwiseInsertIfFalse(uVar14,lVar12,0x8000000080000000);
    if (NAN((float)uVar15)) {
      uVar15 = VectorBitwiseInsertIfFalse(uVar15,(ulonglong)(uint)fVar9 << 0x20,0x8000000080000000);
    }
  }
  else {
    if (ABS(fVar13) == INFINITY) {
      lVar17 = (ulonglong)uVar2 << 0x20;
      goto LAB_0041cc1c;
    }
    if (!bVar3) {
      if ((ABS(fVar5 * fVar6) != INFINITY) && (ABS(fVar9) != INFINITY)) {
        uVar2 = (uint)(ABS(fVar4 * fVar6) == INFINITY);
        bVar3 = uVar2 == 0;
        if (bVar3) {
          uVar2 = LZCOUNT((int)ABS(fVar5 * fVar7) + -0x7f800000);
        }
        if (bVar3 && uVar2 >> 5 == 0) {
          pfVar1 = afStack_24;
          goto LAB_0041cc80;
        }
      }
      uVar11 = VectorBitwiseSelect(0x8000000080000000,in_d1,(ulonglong)(uint)fVar9 << 0x20);
      uVar16 = VectorBitwiseSelect(0x8000000080000000,uVar15,(ulonglong)(uint)fVar9 << 0x20);
      if (NAN((float)in_d1)) {
        in_d1 = uVar11 & 0xffffffff;
      }
      uVar11 = VectorBitwiseSelect(0x8000000080000000,in_d0,(ulonglong)(uint)fVar9 << 0x20);
      if (NAN((float)uVar15)) {
        uVar15 = uVar16 & 0xffffffff;
      }
      if (NAN((float)in_d0)) {
        in_d0 = uVar11 & 0xffffffff;
      }
      if (NAN(fVar13)) {
        uVar14 = VectorBitwiseInsertIfFalse
                           (uVar14,(ulonglong)(uint)fVar9 << 0x20,0x8000000080000000);
      }
    }
  }
  fVar8 = ((float)in_d0 * (float)uVar14 + (float)uVar15 * (float)in_d1) * INFINITY;
  fVar10 = ((float)in_d0 * (float)in_d1 - (float)uVar15 * (float)uVar14) * INFINITY;
  pfVar1 = &local_28;
LAB_0041cc80:
  *pfVar1 = fVar8;
  return fVar10;
}

