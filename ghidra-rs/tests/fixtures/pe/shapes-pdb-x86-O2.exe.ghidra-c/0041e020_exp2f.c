
float __cdecl exp2f(float param_1)

{
  uint uVar1;
  float fVar2;
  double dVar3;
  double dVar4;
  
  fVar2 = ABS(param_1);
  if ((uint)fVar2 < 0x42fc0001) {
    if (0x33000000 < (uint)fVar2) {
LAB_0041e0a5:
      uVar1 = (int)(param_1 + 786432.0) + 8;
      dVar4 = (double)(param_1 - (param_1 + 786432.0 + -786432.0));
      dVar3 = *(double *)(&DAT_0043db90 + (uVar1 & 0xf) * 8) * dVar4;
      return (float)((dVar4 * dVar4 * dVar3 * (dVar4 * 0.009618354961276054 + 0.055505409836769104)
                     + *(double *)(&DAT_0043db90 + (uVar1 & 0xf) * 8) +
                       dVar3 * (dVar4 * 0.24022650718688965 + 0.6931471824645996)) *
                    (double)((ulonglong)((uVar1 & 0xfffffff0) * 0x10000 + 0x3ff00000) << 0x20));
    }
    param_1 = param_1 + 1.0;
  }
  else if ((uint)fVar2 < 0x7f800001) {
    if ((int)param_1 < 0x43000000) {
      if ((((int)param_1 < 0) && (0xc315ffff < (uint)param_1 || SUB42(param_1,0) != 0)) &&
         (0xc315ffff < (uint)param_1)) {
        return 0.0;
      }
      goto LAB_0041e0a5;
    }
    param_1 = param_1 * 1.7014118e+38;
  }
  return param_1;
}

