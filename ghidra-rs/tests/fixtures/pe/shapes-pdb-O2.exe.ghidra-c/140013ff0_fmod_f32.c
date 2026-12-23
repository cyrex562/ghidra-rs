
float __cdecl fmod_f32(float param_1,float param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  
  uVar6 = (int)param_2 * 2;
  if (uVar6 == 0) {
LAB_140014027:
    return (param_1 * param_2) / (param_1 * param_2);
  }
  uVar3 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar3 == 0xff || NAN(param_2)) goto LAB_140014027;
  if ((uint)((int)param_1 * 2) <= uVar6) {
    if ((int)param_1 * 2 != uVar6) {
      return param_1;
    }
    goto LAB_140014151;
  }
  uVar6 = (uint)param_2 >> 0x17 & 0xff;
  if (uVar3 == 0) {
    uVar3 = 0;
    for (iVar1 = (int)param_1 << 9; -1 < iVar1; iVar1 = iVar1 * 2) {
      uVar3 = uVar3 - 1;
    }
    uVar5 = (int)param_1 << (1U - (char)uVar3 & 0x1f);
    if (uVar6 != 0) goto LAB_14001405e;
LAB_1400140a6:
    uVar6 = 0;
    for (iVar1 = (int)param_2 << 9; -1 < iVar1; iVar1 = iVar1 * 2) {
      uVar6 = uVar6 - 1;
    }
    uVar4 = (int)param_2 << (1U - (char)uVar6 & 0x1f);
    if ((int)uVar3 <= (int)uVar6) goto LAB_1400140d5;
LAB_1400140eb:
    do {
      uVar2 = uVar5 - uVar4;
      if ((-1 < (int)uVar2) && (uVar5 = uVar2, uVar2 == 0)) goto LAB_140014151;
      uVar5 = uVar5 * 2;
      uVar3 = uVar3 - 1;
    } while ((int)uVar6 < (int)uVar3);
    uVar4 = uVar5 - uVar4;
    uVar3 = uVar6;
  }
  else {
    uVar5 = (uint)param_1 & 0x7fffff | 0x800000;
    if (uVar6 == 0) goto LAB_1400140a6;
LAB_14001405e:
    uVar4 = (uint)param_2 & 0x7fffff | 0x800000;
    if ((int)uVar6 < (int)uVar3) goto LAB_1400140eb;
LAB_1400140d5:
    uVar4 = uVar5 - uVar4;
  }
  if (((int)uVar4 < 0) || (uVar5 = uVar4, uVar4 != 0)) {
    uVar6 = uVar5;
    if (uVar5 < 0x800000) {
      do {
        uVar6 = uVar5 * 2;
        uVar3 = uVar3 - 1;
        bVar7 = uVar5 < 0x400000;
        uVar5 = uVar6;
      } while (bVar7);
    }
    if ((int)uVar3 < 1) {
      return (float)(uVar6 >> (1U - (char)uVar3 & 0x1f) | (uint)param_1 & 0x80000000);
    }
    return (float)(uVar3 << 0x17 | uVar6 - 0x800000 | (uint)param_1 & 0x80000000);
  }
LAB_140014151:
  return param_1 * 0.0;
}

