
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
  
  fVar3 = __extendhfsf2(param_1);
  if ((int)fVar3 < 0x800000) {
    fVar4 = __extendhfsf2(param_1);
    if (fVar4 == 0.0) {
      fVar4 = -1.0 / (fVar3 * fVar3);
      goto LAB_140012b37;
    }
    if ((int)fVar3 < 0) {
      fVar4 = (fVar3 - fVar3) / 0.0;
      goto LAB_140012b37;
    }
    fVar3 = fVar3 * 33554432.0;
    iVar2 = -0x98;
  }
  else {
    fVar4 = fVar3;
    if (0x7f7fffff < (uint)fVar3) goto LAB_140012b37;
    iVar2 = -0x7f;
    fVar4 = 0.0;
    if (fVar3 == 1.0) goto LAB_140012b37;
  }
  fVar5 = (float)(((int)fVar3 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar6 = fVar5 / (fVar5 + 2.0);
  fVar4 = fVar6 * fVar6;
  fVar7 = fVar4 * fVar4;
  fVar3 = (float)(int)(((int)fVar3 + 0x4afb0dU >> 0x17) + iVar2);
  fVar8 = fVar5 * 0.5 * fVar5;
  fVar4 = fVar3 * 0.6931381 +
          ((fVar3 * 9.058001e-06 +
           (fVar7 * (fVar7 * 0.24279079 + 0.40000972) + fVar4 * (fVar7 * 0.28498787 + 0.6666666) +
           fVar8) * fVar6) - fVar8) + fVar5;
LAB_140012b37:
  fVar1 = __truncsfhf2(fVar4);
  return fVar1;
}

