
uint __cdecl __udivmodsi4(uint param_1,uint param_2,uint *param_3)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  
  uVar1 = 0;
  if ((param_2 != 0) && (param_1 != 0)) {
    uVar3 = 0x1f;
    if (param_2 != 0) {
      for (; param_2 >> uVar3 == 0; uVar3 = uVar3 - 1) {
      }
    }
    if (param_2 == 0) {
      uVar3 = 0x3f;
    }
    uVar5 = 0x1f;
    if (param_1 != 0) {
      for (; param_1 >> uVar5 == 0; uVar5 = uVar5 - 1) {
      }
    }
    if (param_1 == 0) {
      uVar5 = 0x3f;
    }
    uVar6 = (uVar3 ^ 0x1f) - (uVar5 ^ 0x1f);
    if ((uVar6 < 0x20) && (uVar1 = param_1, uVar6 != 0x1f)) {
      iVar4 = ~(uVar3 ^ 0x1f) + (uVar5 ^ 0x1f);
      uVar1 = param_1 << (~(byte)uVar6 & 0x1f);
      uVar3 = param_1 >> ((byte)uVar6 + 1 & 0x1f);
      iVar2 = 0;
      do {
        uVar3 = uVar3 << 1 | uVar1 >> 0x1f;
        uVar1 = iVar2 + uVar1 * 2;
        uVar5 = (int)(~uVar3 + param_2) >> 0x1f;
        iVar2 = -uVar5;
        uVar3 = uVar3 - (uVar5 & param_2);
        iVar4 = iVar4 + 1;
      } while (iVar4 != 0);
      uVar1 = iVar2 + uVar1 * 2;
    }
  }
  *param_3 = param_1 - param_2 * uVar1;
  return uVar1;
}

