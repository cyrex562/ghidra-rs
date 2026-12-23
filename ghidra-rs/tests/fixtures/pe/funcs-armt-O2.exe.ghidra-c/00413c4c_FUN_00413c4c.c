
float FUN_00413c4c(float param_1,float param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  bool bVar6;
  
  uVar4 = (int)param_2 * 2;
  if (((uVar4 == 0) || (NAN(param_2))) || (uVar2 = (uint)ABS(param_1) >> 0x17, uVar2 == 0xff)) {
    return (param_1 * param_2) / (param_1 * param_2);
  }
  if ((uint)((int)param_1 << 1) <= uVar4) {
    if ((int)param_1 * 2 == uVar4) {
      param_1 = param_1 * 0.0;
    }
    return param_1;
  }
  uVar4 = (uint)ABS(param_2) >> 0x17;
  if (uVar2 == 0) {
    uVar2 = 0;
    uVar5 = (int)param_1 << 9;
    if (-1 < (int)uVar5) {
      do {
        uVar2 = uVar2 - 1;
        uVar5 = uVar5 * 2;
      } while (uVar5 < 0x80000000);
    }
    uVar5 = (int)param_1 << (1 - uVar2 & 0xff);
    if (uVar4 != 0) goto LAB_00413c90;
LAB_00413ce8:
    uVar4 = 0;
    uVar3 = (int)param_2 << 9;
    if (-1 < (int)uVar3) {
      do {
        uVar4 = uVar4 - 1;
        uVar3 = uVar3 * 2;
      } while (uVar3 < 0x80000000);
    }
    iVar1 = (int)param_2 << (1 - uVar4 & 0xff);
    uVar3 = uVar2;
    if ((int)uVar2 <= (int)uVar4) goto LAB_00413c9c;
LAB_00413d0e:
    do {
      uVar3 = uVar4;
      uVar4 = uVar5 - iVar1;
      if ((-1 < (int)uVar4) && (uVar5 = uVar4, uVar4 == 0)) goto LAB_00413d52;
      uVar2 = uVar2 - 1;
      uVar5 = uVar5 * 2;
      uVar4 = uVar3;
    } while ((int)uVar3 < (int)uVar2);
    uVar4 = uVar5 - iVar1;
    if ((int)uVar4 < 0) goto LAB_00413d2c;
  }
  else {
    uVar5 = ((uint)param_1 & 0x7fffff) + 0x800000;
    if (uVar4 == 0) goto LAB_00413ce8;
LAB_00413c90:
    iVar1 = ((uint)param_2 & 0x7fffff) + 0x800000;
    uVar3 = uVar2;
    if ((int)uVar4 < (int)uVar2) goto LAB_00413d0e;
LAB_00413c9c:
    uVar4 = uVar5 - iVar1;
    if (0x7fffffff < uVar4) goto LAB_00413d2c;
  }
  uVar5 = uVar4;
  if (uVar4 == 0) {
LAB_00413d52:
    return param_1 * 0.0;
  }
LAB_00413d2c:
  uVar4 = uVar5;
  if (uVar5 >> 0x17 == 0) {
    do {
      uVar3 = uVar3 - 1;
      uVar5 = uVar4 << 1;
      bVar6 = uVar4 < 0x400000;
      uVar4 = uVar5;
    } while (bVar6);
  }
  if ((int)uVar3 < 1) {
    uVar5 = uVar5 >> (1 - uVar3 & 0xff);
  }
  else {
    uVar5 = uVar5 - 0x800000 | uVar3 << 0x17;
  }
  return (float)((uint)param_1 & 0x80000000 | uVar5);
}

