
undefined8 FUN_14002a4e0(undefined4 param_1,undefined8 param_2)

{
  undefined4 *puVar1;
  undefined8 uVar2;
  
  uVar2 = 0;
  if (DAT_140038208 != 0) {
    puVar1 = calloc(1,0x18);
    if (puVar1 == (undefined4 *)0x0) {
      uVar2 = 0xffffffff;
    }
    else {
      *puVar1 = param_1;
      *(undefined8 *)(puVar1 + 2) = param_2;
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
      *(undefined4 **)(puVar1 + 4) = DAT_140039250;
      DAT_140039250 = puVar1;
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_1400381e0);
    }
  }
  return uVar2;
}

