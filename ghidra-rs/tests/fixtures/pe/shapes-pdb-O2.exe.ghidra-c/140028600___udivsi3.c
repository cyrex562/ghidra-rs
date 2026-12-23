
uint __cdecl __udivsi3(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  if ((param_2 == 0) || (param_1 == 0)) {
    return 0;
  }
  uVar7 = 0x1f;
  if (param_2 != 0) {
    for (; param_2 >> uVar7 == 0; uVar7 = uVar7 - 1) {
    }
  }
  uVar6 = 0x1f;
  if (param_1 != 0) {
    for (; param_1 >> uVar6 == 0; uVar6 = uVar6 - 1) {
    }
  }
  uVar3 = (uVar7 ^ 0x1f) - (uVar6 ^ 0x1f);
  if (0x1f < uVar3) {
    return 0;
  }
  if (uVar3 == 0x1f) {
    return param_1;
  }
  uVar1 = uVar3 + 1;
  uVar3 = param_1 << (~(byte)uVar3 & 0x1f);
  uVar2 = param_1 >> ((byte)uVar1 & 0x1f);
  uVar4 = 0;
  if ((uVar7 ^ 0x1f) != (uVar6 ^ 0x1f)) {
    uVar6 = uVar1 & 0x3e;
    uVar4 = 0;
    uVar7 = uVar3;
    do {
      uVar2 = uVar2 << 1 | uVar7 >> 0x1f;
      uVar5 = ~uVar2 + param_2;
      uVar3 = (uVar4 + uVar7 * 2) * 2 | uVar5 >> 0x1f;
      uVar2 = (uVar2 - ((int)uVar5 >> 0x1f & param_2)) * 2 | (uVar7 & 0x7fffffff) >> 0x1e;
      uVar7 = ~uVar2 + param_2;
      uVar4 = uVar7 >> 0x1f;
      uVar2 = uVar2 - ((int)uVar7 >> 0x1f & param_2);
      uVar6 = uVar6 - 2;
      uVar7 = uVar3;
    } while (uVar6 != 0);
    if ((uVar1 & 1) == 0) goto LAB_1400286d3;
  }
  uVar7 = uVar3 >> 0x1f;
  uVar3 = uVar4 + uVar3 * 2;
  uVar4 = param_2 + ~(uVar2 << 1 | uVar7) >> 0x1f;
LAB_1400286d3:
  return uVar4 + uVar3 * 2;
}

