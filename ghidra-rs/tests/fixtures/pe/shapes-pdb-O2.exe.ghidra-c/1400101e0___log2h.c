
float2 __cdecl __log2h(float2 param_1)

{
  float2 fVar1;
  int iVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  float fVar9;
  
  fVar3 = __extendhfsf2(param_1);
  if ((int)fVar3 < 0x800000) {
    fVar4 = __extendhfsf2(param_1);
    if (fVar4 == 0.0) {
      fVar4 = -1.0 / (fVar3 * fVar3);
      goto LAB_14001035c;
    }
    if ((int)fVar3 < 0) {
      fVar4 = (fVar3 - fVar3) / 0.0;
      goto LAB_14001035c;
    }
    fVar3 = fVar3 * 33554432.0;
    iVar2 = -0x98;
  }
  else {
    fVar4 = fVar3;
    if (0x7f7fffff < (uint)fVar3) goto LAB_14001035c;
    iVar2 = -0x7f;
    fVar4 = 0.0;
    if (fVar3 == 1.0) goto LAB_14001035c;
  }
  fVar4 = (float)(((int)fVar3 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar5 = fVar4 / (fVar4 + 2.0);
  fVar6 = fVar5 * fVar5;
  fVar7 = fVar6 * fVar6;
  fVar8 = fVar4 * 0.5 * fVar4;
  fVar9 = (float)((uint)(fVar4 - fVar8) & 0xfffff000);
  fVar4 = (fVar8 + fVar7 * (fVar7 * 0.24279079 + 0.40000972) +
                   fVar6 * (fVar7 * 0.28498787 + 0.6666666)) * fVar5 + ((fVar4 - fVar9) - fVar8);
  fVar4 = (float)(int)(((int)fVar3 + 0x4afb0dU >> 0x17) + iVar2) +
          fVar9 * 1.4428711 + fVar4 * 1.4428711 + (fVar4 + fVar9) * -0.00017605285;
LAB_14001035c:
  fVar1 = __truncsfhf2(fVar4);
  return fVar1;
}

