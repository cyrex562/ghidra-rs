
float2 __cdecl __log10h(float2 param_1)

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
  float fVar10;
  
  fVar9 = __extendhfsf2(param_1);
  if ((int)fVar9 < 0x800000) {
    fVar10 = __extendhfsf2(param_1);
    if (fVar10 == 0.0) {
      fVar10 = -1.0;
      fVar9 = fVar9 * fVar9;
    }
    else {
      if (-1 < (int)fVar9) {
        fVar9 = fVar9 * 33554432.0;
        iVar2 = -0x98;
        goto LAB_0041449a;
      }
      fVar10 = fVar9 - fVar9;
      fVar9 = 0.0;
    }
    fVar10 = fVar10 / fVar9;
  }
  else {
    fVar10 = fVar9;
    if (0x7f7fffff < (uint)fVar9) goto LAB_0041458a;
    iVar2 = -0x7f;
    fVar10 = 0.0;
    if (fVar9 == 1.0) goto LAB_0041458a;
LAB_0041449a:
    fVar10 = (float)(((int)fVar9 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
    fVar3 = fVar10 / (fVar10 + 2.0);
    fVar6 = fVar3 * fVar3;
    fVar4 = fVar6 * fVar6;
    fVar5 = fVar10 * 0.5 * fVar10;
    fVar7 = (float)((uint)(fVar10 - fVar5) & 0xfffff000);
    fVar8 = (float)(int)(((int)fVar9 + 0x4afb0dU >> 0x17) + iVar2);
    fVar9 = (fVar5 + fVar4 * (fVar4 * 0.24279079 + 0.40000972) +
                     fVar6 * (fVar4 * 0.28498787 + 0.6666666)) * fVar3 + ((fVar10 - fVar7) - fVar5);
    fVar10 = fVar8 * 0.3010292 +
             fVar7 * 0.43432617 +
             fVar9 * 0.43432617 + (fVar9 + fVar7) * -3.168997e-05 + fVar8 * 7.903415e-07;
  }
LAB_0041458a:
  fVar1 = __truncsfhf2(fVar10);
  return fVar1;
}

