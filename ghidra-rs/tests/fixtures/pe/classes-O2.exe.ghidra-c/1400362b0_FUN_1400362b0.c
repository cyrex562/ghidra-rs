
undefined * FUN_1400362b0(undefined *param_1)

{
  undefined *puVar1;
  code *pcVar2;
  
  puVar1 = PTR_FUN_14006f060;
  pcVar2 = FUN_140036290;
  if (param_1 != (undefined *)0x0) {
    pcVar2 = (code *)param_1;
  }
  LOCK();
  PTR_FUN_14006f060 = pcVar2;
  UNLOCK();
  return puVar1;
}

