
/* WARNING: Removing unreachable block (ram,0x00268ed0) */
/* WARNING: Removing unreachable block (ram,0x00268f3c) */
/* WARNING: Removing unreachable block (ram,0x00268fc4) */
/* WARNING: Removing unreachable block (ram,0x00268e70) */
/* WARNING: Removing unreachable block (ram,0x00268f94) */
/* WARNING: Removing unreachable block (ram,0x00268f2c) */
/* WARNING: Removing unreachable block (ram,0x00268e98) */

float * __divsc3(ulonglong param_1,float param_2,float param_3,float param_4)

{
  uint uVar1;
  float *pfVar2;
  int iVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  char cVar9;
  float local_res7f7;
  float afStackX_7fb [170];
  
  fVar7 = (float)param_1;
  fVar5 = (float)(param_1 >> 0x20);
  fmaxf(ABS(param_3),ABS(param_4));
  uVar1 = (uint)fVar5 >> 0x17;
  if (uVar1 == 0xff) {
    iVar3 = 0x7fffffff;
    if (0x7f800000 < (uint)fVar5) {
      iVar3 = -0x80000000;
    }
LAB_00268f04:
    if (iVar3 + 0x80000001U < 2) {
    }
    else {
      FUN_00260bec();
      fVar4 = fVar5;
      FUN_00260bec(param_4);
      param_4 = fVar4;
      param_3 = fVar5;
    }
  }
  else {
    if (uVar1 != 0) {
      iVar3 = uVar1 - 0x7f;
      goto LAB_00268f04;
    }
    if (fVar5 != 0.0) {
      iVar3 = 0;
      __clzdi2();
      iVar3 = -0x76 - iVar3;
      goto LAB_00268f04;
    }
    iVar3 = -0x80000000;
  }
  fVar8 = param_3 * param_3 + param_4 * param_4;
  fVar5 = param_4;
  FUN_00260bec((fVar7 * param_3 + param_2 * param_4) / fVar8);
  fVar4 = param_2 * param_3 - fVar7 * param_4;
  FUN_00260bec(fVar4 / fVar8);
  pfVar2 = afStackX_7fb;
  if (((byte)(NAN(fVar5) * '\x03') < 3) || ((byte)(NAN(fVar4) * '\x03') < 3)) goto LAB_00269278;
  fVar5 = (float)fzeros();
  cVar9 = (fVar8 < fVar5) + (fVar5 < fVar8) * '\x02' + (NAN(fVar8) || NAN(fVar5)) * '\x03';
  if (((cVar9 == '\x01' || cVar9 == '\x02') || cVar9 == '\x03') ||
     ((2 < (byte)(NAN(fVar7) * '\x03') && (2 < (byte)(NAN(param_2) * '\x03'))))) {
    if (((ABS(fVar7) != INFINITY) && (ABS(param_2) != INFINITY)) ||
       ((0x7f7fffff < (uint)ABS(param_3) || (0x7f7fffff < (uint)ABS(param_4))))) {
      if ((iVar3 != 0x7fffffff) ||
         ((0x7f7fffff < (uint)ABS(fVar7) || (0x7f7fffff < (uint)ABS(param_2))))) goto LAB_00269278;
      fVar4 = fVar5;
      if (ABS(param_3) == INFINITY) {
        fVar4 = 1.0;
      }
      fVar8 = ABS(fVar4);
      if (((uint)param_3 & 0x80000000) != 0) {
        fVar8 = -ABS(fVar4);
      }
      fVar4 = fVar5;
      if (ABS(param_4) == INFINITY) {
        fVar4 = 1.0;
      }
      fVar6 = ABS(fVar4);
      if (((uint)param_4 & 0x80000000) != 0) {
        fVar6 = -ABS(fVar4);
      }
      param_2 = param_2 * fVar8 - fVar7 * fVar6;
      goto LAB_00269270;
    }
    fVar4 = fVar5;
    if (ABS(fVar7) == INFINITY) {
      fVar4 = 1.0;
    }
    fVar7 = ABS(fVar4);
    if ((param_1 & 0x80000000) != 0) {
      fVar7 = -ABS(fVar4);
    }
    if (ABS(param_2) == INFINITY) {
      fVar5 = 1.0;
    }
    fVar4 = ABS(fVar5);
    if (((uint)param_2 & 0x80000000) != 0) {
      fVar4 = -ABS(fVar5);
    }
    fVar4 = (fVar4 * param_3 - fVar7 * param_4) * INFINITY;
  }
  else {
    fVar5 = INFINITY;
    if (((uint)param_3 & 0x80000000) != 0) {
      fVar5 = -INFINITY;
    }
LAB_00269270:
    fVar4 = param_2 * fVar5;
  }
  pfVar2 = &local_res7f7;
LAB_00269278:
  *pfVar2 = fVar4;
  return pfVar2;
}

