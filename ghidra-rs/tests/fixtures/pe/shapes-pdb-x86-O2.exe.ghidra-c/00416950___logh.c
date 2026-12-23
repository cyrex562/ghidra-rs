
float2 __cdecl __logh(float2 param_1)

{
  float2 fVar1;
  int iVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  
  fVar7 = __extendhfsf2(param_1);
  if ((int)fVar7 < 0x800000) {
    fVar8 = __extendhfsf2(param_1);
    if (fVar8 == 0.0) {
      fVar8 = -1.0;
      fVar7 = fVar7 * fVar7;
    }
    else {
      if (-1 < (int)fVar7) {
        fVar7 = fVar7 * 33554432.0;
        iVar2 = -0x98;
        goto LAB_00416a1a;
      }
      fVar8 = fVar7 - fVar7;
      fVar7 = 0.0;
    }
    fVar8 = fVar8 / fVar7;
  }
  else {
    fVar8 = fVar7;
    if (0x7f7fffff < (uint)fVar7) goto LAB_00416acd;
    iVar2 = -0x7f;
    fVar8 = 0.0;
    if (fVar7 == 1.0) goto LAB_00416acd;
LAB_00416a1a:
    fVar8 = (float)(((int)fVar7 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
    fVar3 = fVar8 / (fVar8 + 2.0);
    fVar6 = fVar8 * 0.5 * fVar8;
    fVar4 = fVar3 * fVar3;
    fVar5 = fVar4 * fVar4;
    fVar7 = (float)(int)(((int)fVar7 + 0x4afb0dU >> 0x17) + iVar2);
    fVar8 = fVar7 * 0.6931381 +
            ((fVar7 * 9.058001e-06 +
             (fVar5 * (fVar5 * 0.24279079 + 0.40000972) + fVar4 * (fVar5 * 0.28498787 + 0.6666666) +
             fVar6) * fVar3) - fVar6) + fVar8;
  }
LAB_00416acd:
  fVar1 = __truncsfhf2(fVar8);
  return fVar1;
}

