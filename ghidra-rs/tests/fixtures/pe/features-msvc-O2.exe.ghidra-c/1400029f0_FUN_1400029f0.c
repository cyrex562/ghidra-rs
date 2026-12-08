
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint FUN_1400029f0(uint param_1)

{
  code *pcVar1;
  bool bVar2;
  int in_EAX;
  undefined3 extraout_var;
  uint uVar3;
  undefined4 uVar4;
  
  if (DAT_140006239 == '\0') {
    if (1 < param_1) {
      FUN_140002d50(5);
      pcVar1 = (code *)swi(3);
      uVar4 = (*pcVar1)();
      return uVar4;
    }
    bVar2 = FUN_140003190();
    in_EAX = CONCAT31(extraout_var,bVar2);
    if ((in_EAX == 0) || (param_1 != 0)) {
      DAT_140006240 = 0xffffffffffffffff;
      uRam0000000140006248 = 0xffffffffffffffff;
      _DAT_140006250 = 0xffffffffffffffff;
      _DAT_140006258 = 0xffffffffffffffff;
      uRam0000000140006260 = 0xffffffffffffffff;
      _DAT_140006268 = 0xffffffffffffffff;
    }
    else {
      uVar3 = _initialize_onexit_table(&DAT_140006240);
      if (uVar3 != 0) {
LAB_140002a33:
        return uVar3 & 0xffffff00;
      }
      uVar3 = _initialize_onexit_table(&DAT_140006258);
      in_EAX = 0;
      if (uVar3 != 0) goto LAB_140002a33;
    }
    DAT_140006239 = '\x01';
  }
  return CONCAT31((int3)((uint)in_EAX >> 8),1);
}

