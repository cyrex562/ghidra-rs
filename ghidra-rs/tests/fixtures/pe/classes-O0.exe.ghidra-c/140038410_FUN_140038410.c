
undefined8 FUN_140038410(undefined4 param_1,undefined8 param_2)

{
  undefined4 *puVar1;
  undefined8 uVar2;
  
  uVar2 = 0;
  if (DAT_1400724b8 != 0) {
    puVar1 = calloc(1,0x18);
    if (puVar1 == (undefined4 *)0x0) {
      uVar2 = 0xffffffff;
    }
    else {
      *puVar1 = param_1;
      *(undefined8 *)(puVar1 + 2) = param_2;
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_140072490);
      *(undefined4 **)(puVar1 + 4) = DAT_1400735c8;
      DAT_1400735c8 = puVar1;
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140072490);
    }
  }
  return uVar2;
}

