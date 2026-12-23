
undefined4 FUN_0042b8fc(undefined4 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
  if (DAT_004370c0 != 0) {
    puVar1 = calloc(1,0xc);
    if (puVar1 == (undefined4 *)0x0) {
      return 0xffffffff;
    }
    *puVar1 = param_1;
    puVar1[1] = param_2;
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_004370a8);
    puVar1[2] = DAT_004370f8;
    DAT_004370f8 = puVar1;
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_004370a8);
  }
  return 0;
}

