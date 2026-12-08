
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint FUN_140005860(uint param_1)

{
  code *pcVar1;
  bool bVar2;
  int in_EAX;
  undefined3 extraout_var;
  uint uVar3;
  undefined4 uVar4;
  
  if (DAT_140009261 == '\0') {
    if (1 < param_1) {
      FUN_140005bb0(5);
      pcVar1 = (code *)swi(3);
      uVar4 = (*pcVar1)();
      return uVar4;
    }
    bVar2 = FUN_140005ff0();
    in_EAX = CONCAT31(extraout_var,bVar2);
    if ((in_EAX == 0) || (param_1 != 0)) {
      DAT_140009268 = 0xffffffffffffffff;
      uRam0000000140009270 = 0xffffffffffffffff;
      _DAT_140009278 = 0xffffffffffffffff;
      _DAT_140009280 = 0xffffffffffffffff;
      uRam0000000140009288 = 0xffffffffffffffff;
      _DAT_140009290 = 0xffffffffffffffff;
    }
    else {
      uVar3 = _initialize_onexit_table(&DAT_140009268);
      if (uVar3 != 0) {
LAB_1400058a3:
        return uVar3 & 0xffffff00;
      }
      uVar3 = _initialize_onexit_table(&DAT_140009280);
      in_EAX = 0;
      if (uVar3 != 0) goto LAB_1400058a3;
    }
    DAT_140009261 = '\x01';
  }
  return CONCAT31((int3)((uint)in_EAX >> 8),1);
}

