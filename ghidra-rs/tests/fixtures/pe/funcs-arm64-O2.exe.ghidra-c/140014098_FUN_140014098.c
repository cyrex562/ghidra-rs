
float2 FUN_140014098(float2 param_1)

{
  uint uVar1;
  float fVar2;
  double dVar3;
  float fVar4;
  double dVar5;
  
  fVar2 = (float)param_1;
  fVar4 = ABS(fVar2);
  if ((uint)fVar4 < 0x42fc0001) {
    if ((uint)fVar4 < 0x33000001) {
      fVar4 = fVar2 + 1.0;
      goto LAB_1400141dc;
    }
  }
  else {
    if (0x7f800000 < (uint)fVar4) {
      fVar4 = fVar2;
      goto LAB_1400141dc;
    }
    if (0x42ffffff < (int)fVar2) {
      fVar4 = fVar2 * 1.7014118e+38;
      goto LAB_1400141dc;
    }
    if (((int)fVar2 < 0) && ((0xc315ffff < (uint)fVar2 || (((uint)fVar2 & 0xffff) != 0)))) {
      fVar4 = 0.0;
      if (0xc315ffff < (uint)fVar2) goto LAB_1400141dc;
    }
  }
  uVar1 = (int)(fVar2 + 786432.0) + 8;
  dVar3 = (double)(fVar2 - (fVar2 + 786432.0 + -786432.0));
  dVar5 = *(double *)(&DAT_14002ba28 + (ulonglong)(uVar1 & 0xf) * 8) * dVar3;
  fVar4 = (float)((*(double *)(&DAT_14002ba28 + (ulonglong)(uVar1 & 0xf) * 8) +
                   (dVar3 * 0.24022650718688965 + 0.6931471824645996) * dVar5 +
                  (dVar3 * 0.009618354961276054 + 0.055505409836769104) * dVar3 * dVar3 * dVar5) *
                 (double)((ulonglong)((uVar1 >> 4) + 0x3ff) << 0x34));
LAB_1400141dc:
  return (float2)fVar4;
}

