
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint FUN_140003270(uint param_1)

{
  code *pcVar1;
  bool bVar2;
  int in_EAX;
  undefined3 extraout_var;
  uint uVar3;
  undefined4 uVar4;
  
  if (DAT_140006289 == '\0') {
    if (1 < param_1) {
      FUN_1400035c0(5);
      pcVar1 = (code *)swi(3);
      uVar4 = (*pcVar1)();
      return uVar4;
    }
    bVar2 = FUN_140003750();
    in_EAX = CONCAT31(extraout_var,bVar2);
    if ((in_EAX == 0) || (param_1 != 0)) {
      DAT_140006290 = 0xffffffffffffffff;
      uRam0000000140006298 = 0xffffffffffffffff;
      _DAT_1400062a0 = 0xffffffffffffffff;
      _DAT_1400062a8 = 0xffffffffffffffff;
      uRam00000001400062b0 = 0xffffffffffffffff;
      _DAT_1400062b8 = 0xffffffffffffffff;
    }
    else {
      uVar3 = _initialize_onexit_table(&DAT_140006290);
      if (uVar3 != 0) {
LAB_1400032b3:
        return uVar3 & 0xffffff00;
      }
      uVar3 = _initialize_onexit_table(&DAT_1400062a8);
      in_EAX = 0;
      if (uVar3 != 0) goto LAB_1400032b3;
    }
    DAT_140006289 = '\x01';
  }
  return CONCAT31((int3)((uint)in_EAX >> 8),1);
}

