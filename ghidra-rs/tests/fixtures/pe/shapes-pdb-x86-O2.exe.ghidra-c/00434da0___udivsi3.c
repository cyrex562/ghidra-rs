
uint __cdecl __udivsi3(uint param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  
  uVar1 = 0;
  if ((param_2 != 0) && (param_1 != 0)) {
    uVar4 = 0x1f;
    if (param_2 != 0) {
      for (; param_2 >> uVar4 == 0; uVar4 = uVar4 - 1) {
      }
    }
    if (param_2 == 0) {
      uVar4 = 0x3f;
    }
    uVar6 = 0x1f;
    if (param_1 != 0) {
      for (; param_1 >> uVar6 == 0; uVar6 = uVar6 - 1) {
      }
    }
    if (param_1 == 0) {
      uVar6 = 0x3f;
    }
    uVar3 = (uVar4 ^ 0x1f) - (uVar6 ^ 0x1f);
    if (uVar3 < 0x20) {
      if (uVar3 == 0x1f) {
        uVar1 = param_1;
      }
      else {
        iVar5 = ~(uVar4 ^ 0x1f) + (uVar6 ^ 0x1f);
        uVar1 = param_1 << (~(byte)uVar3 & 0x1f);
        uVar4 = param_1 >> ((byte)uVar3 + 1 & 0x1f);
        iVar2 = 0;
        do {
          uVar4 = uVar4 << 1 | uVar1 >> 0x1f;
          uVar1 = iVar2 + uVar1 * 2;
          uVar6 = (int)(~uVar4 + param_2) >> 0x1f;
          iVar2 = -uVar6;
          uVar4 = uVar4 - (uVar6 & param_2);
          iVar5 = iVar5 + 1;
        } while (iVar5 != 0);
        uVar1 = iVar2 + uVar1 * 2;
      }
    }
  }
  return uVar1;
}

