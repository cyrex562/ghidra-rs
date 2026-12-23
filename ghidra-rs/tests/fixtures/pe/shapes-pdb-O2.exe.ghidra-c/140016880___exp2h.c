
float2 __cdecl __exp2h(float2 param_1)

{
  double dVar1;
  float2 fVar2;
  uint uVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  double dVar7;
  
  fVar5 = __extendhfsf2(param_1);
  fVar4 = ABS(fVar5);
  if ((uint)fVar4 < 0x42fc0001) {
    if ((uint)fVar4 < 0x33000001) {
      fVar6 = fVar5 + 1.0;
      goto LAB_14001699c;
    }
  }
  else {
    fVar6 = fVar5;
    if (0x7f800000 < (uint)fVar4) goto LAB_14001699c;
    if (0x42ffffff < (int)fVar5) {
      fVar6 = fVar5 * 1.7014118e+38;
      goto LAB_14001699c;
    }
    if ((((int)fVar5 < 0) && (0xc315ffff < (uint)fVar5 || SUB42(fVar5,0) != 0)) &&
       (fVar6 = 0.0, 0xc315ffff < (uint)fVar5)) goto LAB_14001699c;
  }
  uVar3 = (int)(fVar5 + 786432.0) + 8;
  dVar1 = (double)(fVar5 - (fVar5 + 786432.0 + -786432.0));
  dVar7 = *(double *)(&DAT_140031ab0 + (ulonglong)(uVar3 & 0xf) * 8) * dVar1;
  fVar6 = (float)((dVar1 * dVar1 * dVar7 * (dVar1 * 0.009618354961276054 + 0.055505409836769104) +
                  *(double *)(&DAT_140031ab0 + (ulonglong)(uVar3 & 0xf) * 8) +
                  dVar7 * (dVar1 * 0.24022650718688965 + 0.6931471824645996)) *
                 (double)((ulonglong)((uVar3 >> 4) + 0x3ff) << 0x34));
LAB_14001699c:
  fVar2 = __truncsfhf2(fVar6);
  return fVar2;
}

