
undefined * FUN_140038d20(undefined *param_1)

{
  undefined *puVar1;
  code *pcVar2;
  
  puVar1 = PTR_FUN_140072058;
  pcVar2 = FUN_140038bf0;
  if (param_1 != (undefined *)0x0) {
    pcVar2 = (code *)param_1;
  }
  LOCK();
  PTR_FUN_140072058 = pcVar2;
  UNLOCK();
  return puVar1;
}

