
undefined * FUN_140038d00(undefined *param_1)

{
  undefined *puVar1;
  code *pcVar2;
  
  puVar1 = PTR_FUN_140072060;
  pcVar2 = FUN_140038ce0;
  if (param_1 != (undefined *)0x0) {
    pcVar2 = (code *)param_1;
  }
  LOCK();
  PTR_FUN_140072060 = pcVar2;
  UNLOCK();
  return puVar1;
}

