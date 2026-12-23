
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
  
  fVar8 = __extendhfsf2(param_1);
  if ((int)fVar8 < 0x800000) {
    fVar9 = __extendhfsf2(param_1);
    if (fVar9 == 0.0) {
      fVar9 = -1.0;
      fVar8 = fVar8 * fVar8;
    }
    else {
      if (-1 < (int)fVar8) {
        fVar8 = fVar8 * 33554432.0;
        iVar2 = -0x98;
        goto LAB_0041205b;
      }
      fVar9 = fVar8 - fVar8;
      fVar8 = 0.0;
    }
    fVar9 = fVar9 / fVar8;
  }
  else {
    fVar9 = fVar8;
    if (0x7f7fffff < (uint)fVar8) goto LAB_00412133;
    iVar2 = -0x7f;
    fVar9 = 0.0;
    if (fVar8 == 1.0) goto LAB_00412133;
LAB_0041205b:
    fVar9 = (float)(((int)fVar8 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
    fVar3 = fVar9 / (fVar9 + 2.0);
    fVar6 = fVar3 * fVar3;
    fVar4 = fVar6 * fVar6;
    fVar5 = fVar9 * 0.5 * fVar9;
    fVar7 = (float)((uint)(fVar9 - fVar5) & 0xfffff000);
    fVar9 = (fVar5 + fVar4 * (fVar4 * 0.24279079 + 0.40000972) +
                     fVar6 * (fVar4 * 0.28498787 + 0.6666666)) * fVar3 + ((fVar9 - fVar7) - fVar5);
    fVar9 = (float)(int)(((int)fVar8 + 0x4afb0dU >> 0x17) + iVar2) +
            fVar7 * 1.4428711 + fVar9 * 1.4428711 + (fVar9 + fVar7) * -0.00017605285;
  }
LAB_00412133:
  fVar1 = __truncsfhf2(fVar9);
  return fVar1;
}

