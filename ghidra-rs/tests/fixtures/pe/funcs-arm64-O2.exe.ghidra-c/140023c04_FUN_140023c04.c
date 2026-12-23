
undefined8 FUN_140023c04(undefined4 param_1,undefined8 param_2)

{
  undefined4 *puVar1;
  
  if (DAT_14002f098 != 0) {
    puVar1 = calloc(1,0x18);
    if (puVar1 == (undefined4 *)0x0) {
      return 0xffffffff;
    }
    *puVar1 = param_1;
    *(undefined8 *)(puVar1 + 2) = param_2;
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_14002f070);
    *(undefined4 **)(puVar1 + 4) = DAT_140030110;
    DAT_140030110 = puVar1;
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002f070);
  }
  return 0;
}

