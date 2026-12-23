
void FUN_180015340(float param_1)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  
  if (NAN(param_1)) {
    return;
  }
  fVar2 = ABS(param_1);
  uVar1 = -((int)param_1 >> 0x1f);
  if ((uint)fVar2 < 0x42aeac50) {
    if ((uint)fVar2 < 0x3eb17219) {
      if ((uint)fVar2 < 0x39000001) {
        return;
      }
      uVar1 = 0;
      fVar3 = 0.0;
      fVar2 = param_1;
      goto LAB_180015468;
    }
    if (0x3f851592 < (uint)fVar2) goto LAB_180015418;
    uVar1 = (uVar1 ^ 1) + ((int)param_1 >> 0x1f);
  }
  else {
    if (0x7f800000 < (uint)fVar2) {
      return;
    }
    if ((-1 < (int)param_1) && (0x42b17217 < (uint)fVar2)) {
      return;
    }
    if (((int)param_1 < 0) && (0x42cff1b4 < (uint)fVar2)) {
      return;
    }
LAB_180015418:
    uVar1 = (uint)(param_1 * 1.442695 + *(float *)(&DAT_18002c1c8 + (ulonglong)uVar1 * 4));
  }
  fVar3 = (float)(int)uVar1 * 1.4286068e-06;
  fVar2 = param_1 + (float)(int)uVar1 * -0.69314575;
  param_1 = fVar2 - fVar3;
LAB_180015468:
  fVar4 = param_1 - param_1 * param_1 * (param_1 * param_1 * -0.0027667333 + 0.16666625);
  if (uVar1 == 0) {
    return;
  }
  FUN_18001551c(ZEXT416((uint)(fVar2 + ((param_1 * fVar4) / (2.0 - fVar4) - fVar3) + 1.0)),uVar1);
  return;
}

