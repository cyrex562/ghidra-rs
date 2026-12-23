
undefined4 FUN_18001901c(undefined1 param_1 [16],uint param_2)

{
  uint uVar1;
  float2 fVar2;
  undefined2 uVar3;
  float2 fVar4;
  undefined2 uVar5;
  
  fVar2 = param_1._0_2_;
  fVar4 = FLOAT_UNKNOWN;
  uVar5 = 0;
  if ((param_2 & 1) != 0) {
    fVar4 = fVar2;
    uVar5 = param_1._2_2_;
  }
  if (2 < param_2 + 1) {
    uVar1 = param_2;
    do {
      uVar1 = (int)uVar1 / 2;
      fVar2 = (float2)((float)fVar2 * (float)fVar2);
      if ((uVar1 & 1) != 0) {
        uVar5 = 0;
        fVar4 = (float2)((float)fVar4 * (float)fVar2);
      }
    } while (2 < uVar1 + 1);
  }
  fVar2 = (float2)(1.0 / (float)fVar4);
  uVar3 = 0;
  if (-1 < (int)param_2) {
    fVar2 = fVar4;
    uVar3 = uVar5;
  }
  return CONCAT22(uVar3,fVar2);
}

