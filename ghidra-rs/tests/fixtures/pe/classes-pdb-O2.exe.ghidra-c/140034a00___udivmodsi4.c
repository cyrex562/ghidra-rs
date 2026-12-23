
uint __cdecl __udivmodsi4(uint param_1,uint param_2,uint *param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar3 = 0;
  if ((param_2 == 0) || (param_1 == 0)) goto LAB_140034ae2;
  uVar4 = 0x1f;
  if (param_2 != 0) {
    for (; param_2 >> uVar4 == 0; uVar4 = uVar4 - 1) {
    }
  }
  uVar2 = 0x1f;
  if (param_1 != 0) {
    for (; param_1 >> uVar2 == 0; uVar2 = uVar2 - 1) {
    }
  }
  uVar5 = (uVar4 ^ 0x1f) - (uVar2 ^ 0x1f);
  if ((0x1f < uVar5) || (uVar3 = param_1, uVar5 == 0x1f)) goto LAB_140034ae2;
  uVar1 = uVar5 + 1;
  uVar5 = param_1 << (~(byte)uVar5 & 0x1f);
  uVar6 = param_1 >> ((byte)uVar1 & 0x1f);
  uVar3 = 0;
  if ((uVar4 ^ 0x1f) == (uVar2 ^ 0x1f)) {
LAB_140034ac8:
    uVar4 = uVar5 >> 0x1f;
    uVar5 = uVar3 + uVar5 * 2;
    uVar3 = ~(uVar6 << 1 | uVar4) + param_2 >> 0x1f;
  }
  else {
    uVar2 = uVar1 & 0x3e;
    uVar3 = 0;
    uVar4 = uVar5;
    do {
      uVar7 = uVar6 << 1 | uVar4 >> 0x1f;
      uVar6 = ~uVar7 + param_2;
      uVar5 = (uVar3 + uVar4 * 2) * 2 | uVar6 >> 0x1f;
      uVar6 = (uVar7 - ((int)uVar6 >> 0x1f & param_2)) * 2 | (uVar4 & 0x7fffffff) >> 0x1e;
      uVar4 = ~uVar6 + param_2;
      uVar3 = uVar4 >> 0x1f;
      uVar6 = uVar6 - ((int)uVar4 >> 0x1f & param_2);
      uVar2 = uVar2 - 2;
      uVar4 = uVar5;
    } while (uVar2 != 0);
    if ((uVar1 & 1) != 0) goto LAB_140034ac8;
  }
  uVar3 = uVar3 + uVar5 * 2;
LAB_140034ae2:
  *param_3 = param_1 - param_2 * uVar3;
  return uVar3;
}

