
undefined8 FUN_1400059a0(char param_1)

{
  undefined8 uVar1;
  bool bVar2;
  undefined7 extraout_var;
  undefined8 uVar3;
  
  bVar2 = FUN_140005ff0();
  uVar1 = DAT_140009258;
  uVar3 = CONCAT71(extraout_var,bVar2);
  if (((int)uVar3 != 0) && (param_1 == '\0')) {
    LOCK();
    DAT_140009258 = 0;
    UNLOCK();
    uVar3 = uVar1;
  }
  return uVar3;
}

