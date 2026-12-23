
float FUN_00417fb0(float param_1)

{
  uint uVar1;
  float fVar2;
  double dVar3;
  double dVar4;
  
  fVar2 = ABS(param_1);
  if ((uint)fVar2 < 0x42fc0001) {
    if ((uint)fVar2 < 0x33000001) {
      return param_1 + 1.0;
    }
  }
  else {
    if (0x7f800000 < (uint)fVar2) {
      return param_1;
    }
    if (0x42ffffff < (int)param_1) {
      return param_1 * 1.7014118e+38;
    }
    if ((0x7fffffff < (uint)param_1) &&
       (((0xc315ffff < (uint)param_1 || (((uint)param_1 & 0xffff) != 0)) &&
        (0xc315ffff < (uint)param_1)))) {
      return 0.0;
    }
  }
  dVar4 = (double)(param_1 - (param_1 + 786432.0 + -786432.0));
  uVar1 = (int)(param_1 + 786432.0) + 8;
  dVar3 = *(double *)(&DAT_004320f8 + (uVar1 & 0xf) * 8) * dVar4;
  return (float)((*(double *)(&DAT_004320f8 + (uVar1 & 0xf) * 8) +
                  (dVar4 * 0.24022650718688965 + 0.6931471824645996) * dVar3 +
                 (dVar4 * 0.009618354961276054 + 0.055505409836769104) * dVar4 * dVar4 * dVar3) *
                (double)((ulonglong)(((uVar1 >> 4) + 0x3ff) * 0x100000) << 0x20));
}

