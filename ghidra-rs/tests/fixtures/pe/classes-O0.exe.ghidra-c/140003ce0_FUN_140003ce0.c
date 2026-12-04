
undefined8 FUN_140003ce0(void)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  ulonglong local_20;
  ulonglong local_18;
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (longlong)register0x00000020 - 8U;
  local_18 = FUN_140003df0();
  local_20 = FUN_140003e10();
  puVar2 = (undefined8 *)FUN_140003dc0(&local_18,&local_20);
  uVar1 = *puVar2;
  if (DAT_140072038 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140012970();
  }
  return uVar1;
}

