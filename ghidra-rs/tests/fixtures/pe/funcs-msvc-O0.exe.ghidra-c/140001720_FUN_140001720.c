
undefined8 FUN_140001720(char param_1)

{
  undefined8 uVar1;
  bool bVar2;
  undefined7 extraout_var;
  undefined8 uVar3;
  
  bVar2 = FUN_140001d80();
  uVar1 = DAT_1400030a8;
  uVar3 = CONCAT71(extraout_var,bVar2);
  if (((int)uVar3 != 0) && (param_1 == '\0')) {
    LOCK();
    DAT_1400030a8 = 0;
    UNLOCK();
    uVar3 = uVar1;
  }
  return uVar3;
}

