
uint __cdecl __umodsi3(uint param_1,uint param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  
  uVar3 = 0;
  if ((param_2 != 0) && (param_1 != 0)) {
    uVar5 = 0x1f;
    if (param_2 != 0) {
      for (; param_2 >> uVar5 == 0; uVar5 = uVar5 - 1) {
      }
    }
    if (param_2 == 0) {
      uVar5 = 0x3f;
    }
    uVar4 = 0x1f;
    if (param_1 != 0) {
      for (; param_1 >> uVar4 == 0; uVar4 = uVar4 - 1) {
      }
    }
    if (param_1 == 0) {
      uVar4 = 0x3f;
    }
    uVar2 = (uVar5 ^ 0x1f) - (uVar4 ^ 0x1f);
    if ((uVar2 < 0x20) && (uVar3 = param_1, uVar2 != 0x1f)) {
      iVar6 = ~(uVar5 ^ 0x1f) + (uVar4 ^ 0x1f);
      uVar3 = param_1 << (~(byte)uVar2 & 0x1f);
      uVar5 = param_1 >> ((byte)uVar2 + 1 & 0x1f);
      iVar1 = 0;
      do {
        uVar5 = uVar5 << 1 | uVar3 >> 0x1f;
        uVar3 = iVar1 + uVar3 * 2;
        uVar4 = (int)(~uVar5 + param_2) >> 0x1f;
        iVar1 = -uVar4;
        uVar5 = uVar5 - (uVar4 & param_2);
        iVar6 = iVar6 + 1;
      } while (iVar6 != 0);
      uVar3 = iVar1 + uVar3 * 2;
    }
  }
  return param_1 - uVar3 * param_2;
}

