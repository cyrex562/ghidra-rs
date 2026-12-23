
float2 __cdecl __exp2h(float2 param_1)

{
  float2 fVar1;
  uint uVar2;
  float fVar3;
  float fVar4;
  double dVar5;
  double dVar6;
  float fVar7;
  
  fVar7 = __extendhfsf2(param_1);
  fVar3 = ABS(fVar7);
  if ((uint)fVar3 < 0x42fc0001) {
    if ((uint)fVar3 < 0x33000001) {
      fVar4 = fVar7 + 1.0;
      goto LAB_0041d118;
    }
  }
  else {
    fVar4 = fVar7;
    if (0x7f800000 < (uint)fVar3) goto LAB_0041d118;
    if (0x42ffffff < (int)fVar7) {
      fVar4 = fVar7 * 1.7014118e+38;
      goto LAB_0041d118;
    }
    if ((((int)fVar7 < 0) && (0xc315ffff < (uint)fVar7 || SUB42(fVar7,0) != 0)) &&
       (fVar4 = 0.0, 0xc315ffff < (uint)fVar7)) goto LAB_0041d118;
  }
  uVar2 = (int)(fVar7 + 786432.0) + 8;
  dVar6 = (double)(fVar7 - (fVar7 + 786432.0 + -786432.0));
  dVar5 = *(double *)(&DAT_0043db90 + (uVar2 & 0xf) * 8) * dVar6;
  fVar4 = (float)((dVar6 * dVar6 * dVar5 * (dVar6 * 0.009618354961276054 + 0.055505409836769104) +
                  *(double *)(&DAT_0043db90 + (uVar2 & 0xf) * 8) +
                  dVar5 * (dVar6 * 0.24022650718688965 + 0.6931471824645996)) *
                 (double)((ulonglong)((uVar2 & 0xfffffff0) * 0x10000 + 0x3ff00000) << 0x20));
LAB_0041d118:
  fVar1 = __truncsfhf2(fVar4);
  return fVar1;
}

