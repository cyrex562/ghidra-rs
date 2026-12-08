
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint FUN_1400015e0(uint param_1)

{
  code *pcVar1;
  bool bVar2;
  int in_EAX;
  undefined3 extraout_var;
  uint uVar3;
  undefined4 uVar4;
  
  if (DAT_1400030b1 == '\0') {
    if (1 < param_1) {
      FUN_140001940(5);
      pcVar1 = (code *)swi(3);
      uVar4 = (*pcVar1)();
      return uVar4;
    }
    bVar2 = FUN_140001d80();
    in_EAX = CONCAT31(extraout_var,bVar2);
    if ((in_EAX == 0) || (param_1 != 0)) {
      DAT_1400030b8 = 0xffffffffffffffff;
      uRam00000001400030c0 = 0xffffffffffffffff;
      _DAT_1400030c8 = 0xffffffffffffffff;
      _DAT_1400030d0 = 0xffffffffffffffff;
      uRam00000001400030d8 = 0xffffffffffffffff;
      _DAT_1400030e0 = 0xffffffffffffffff;
    }
    else {
      uVar3 = _initialize_onexit_table(&DAT_1400030b8);
      if (uVar3 != 0) {
LAB_140001623:
        return uVar3 & 0xffffff00;
      }
      uVar3 = _initialize_onexit_table(&DAT_1400030d0);
      in_EAX = 0;
      if (uVar3 != 0) goto LAB_140001623;
    }
    DAT_1400030b1 = '\x01';
  }
  return CONCAT31((int3)((uint)in_EAX >> 8),1);
}

