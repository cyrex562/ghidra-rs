
float FUN_140023880(float param_1)

{
  double dVar1;
  uint uVar2;
  float fVar3;
  double dVar4;
  
  fVar3 = ABS(param_1);
  if ((uint)fVar3 < 0x42fc0001) {
    if (0x33000000 < (uint)fVar3) {
LAB_1400238ff:
      uVar2 = (int)(param_1 + 786432.0) + 8;
      dVar1 = (double)(param_1 - (param_1 + 786432.0 + -786432.0));
      dVar4 = *(double *)(&DAT_14005e830 + (ulonglong)(uVar2 & 0xf) * 8) * dVar1;
      return (float)((dVar1 * dVar1 * dVar4 * (dVar1 * 0.009618354961276054 + 0.055505409836769104)
                     + *(double *)(&DAT_14005e830 + (ulonglong)(uVar2 & 0xf) * 8) +
                       dVar4 * (dVar1 * 0.24022650718688965 + 0.6931471824645996)) *
                    (double)((ulonglong)((uVar2 >> 4) + 0x3ff) << 0x34));
    }
    param_1 = param_1 + 1.0;
  }
  else if ((uint)fVar3 < 0x7f800001) {
    if ((int)param_1 < 0x43000000) {
      if ((((int)param_1 < 0) && (0xc315ffff < (uint)param_1 || SUB42(param_1,0) != 0)) &&
         (0xc315ffff < (uint)param_1)) {
        return 0.0;
      }
      goto LAB_1400238ff;
    }
    param_1 = param_1 * 1.7014118e+38;
  }
  return param_1;
}

