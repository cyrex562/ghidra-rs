
float2 FUN_14000f540(float2 param_1)

{
  int iVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  
  fVar3 = (float)param_1;
  if ((int)fVar3 < 0x800000) {
    if ((float)param_1 != 0.0) {
      if ((int)fVar3 < 0) {
        return (float2)((fVar3 - fVar3) / 0.0);
      }
      iVar1 = -0x98;
      fVar3 = fVar3 * 33554432.0;
LAB_14000f5b4:
      fVar2 = (float)(((int)fVar3 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
      fVar5 = fVar2 / (fVar2 + 2.0);
      fVar6 = fVar5 * fVar5;
      fVar8 = fVar6 * fVar6;
      fVar7 = fVar2 * fVar2 * 0.5;
      fVar4 = (float)((uint)(fVar2 - fVar7) & 0xfffff000);
      fVar2 = ((fVar2 - fVar4) - fVar7) +
              fVar5 * (fVar7 + fVar6 * (fVar8 * 0.28498787 + 0.6666666) +
                               fVar8 * (fVar8 * 0.24279079 + 0.40000972));
      return (float2)(fVar4 * 1.4428711 + fVar2 * 1.4428711 + (fVar2 + fVar4) * -0.00017605285 +
                     (float)(int)(iVar1 + ((int)fVar3 + 0x4afb0dU >> 0x17)));
    }
    fVar4 = -1.0 / (fVar3 * fVar3);
  }
  else {
    fVar4 = fVar3;
    if (((uint)fVar3 >> 0x17 < 0xff) && (fVar4 = 0.0, fVar3 != 1.0)) {
      iVar1 = -0x7f;
      goto LAB_14000f5b4;
    }
  }
  return (float2)fVar4;
}

