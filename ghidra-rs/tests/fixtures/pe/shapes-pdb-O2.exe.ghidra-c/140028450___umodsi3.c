
uint __cdecl __umodsi3(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar3 = 0;
  if ((param_2 == 0) || (param_1 == 0)) goto LAB_140028522;
  uVar4 = 0x1f;
  if (param_2 != 0) {
    for (; param_2 >> uVar4 == 0; uVar4 = uVar4 - 1) {
    }
  }
  uVar7 = 0x1f;
  if (param_1 != 0) {
    for (; param_1 >> uVar7 == 0; uVar7 = uVar7 - 1) {
    }
  }
  uVar2 = (uVar4 ^ 0x1f) - (uVar7 ^ 0x1f);
  if ((0x1f < uVar2) || (uVar3 = param_1, uVar2 == 0x1f)) goto LAB_140028522;
  uVar1 = uVar2 + 1;
  uVar2 = param_1 << (~(byte)uVar2 & 0x1f);
  uVar5 = param_1 >> ((byte)uVar1 & 0x1f);
  uVar3 = 0;
  if ((uVar4 ^ 0x1f) == (uVar7 ^ 0x1f)) {
LAB_140028508:
    uVar4 = uVar2 >> 0x1f;
    uVar2 = uVar3 + uVar2 * 2;
    uVar3 = ~(uVar5 << 1 | uVar4) + param_2 >> 0x1f;
  }
  else {
    uVar7 = uVar1 & 0x3e;
    uVar3 = 0;
    uVar4 = uVar2;
    do {
      uVar6 = uVar5 << 1 | uVar4 >> 0x1f;
      uVar5 = ~uVar6 + param_2;
      uVar2 = (uVar3 + uVar4 * 2) * 2 | uVar5 >> 0x1f;
      uVar5 = (uVar6 - ((int)uVar5 >> 0x1f & param_2)) * 2 | (uVar4 & 0x7fffffff) >> 0x1e;
      uVar4 = ~uVar5 + param_2;
      uVar3 = uVar4 >> 0x1f;
      uVar5 = uVar5 - ((int)uVar4 >> 0x1f & param_2);
      uVar7 = uVar7 - 2;
      uVar4 = uVar2;
    } while (uVar7 != 0);
    if ((uVar1 & 1) != 0) goto LAB_140028508;
  }
  uVar3 = uVar3 + uVar2 * 2;
LAB_140028522:
  return param_1 - uVar3 * param_2;
}

