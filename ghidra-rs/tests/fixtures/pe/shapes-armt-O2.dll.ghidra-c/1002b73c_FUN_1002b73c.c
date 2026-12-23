
undefined4 FUN_1002b73c(undefined4 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
  if (DAT_100360ac != 0) {
    puVar1 = calloc(1,0xc);
    if (puVar1 == (undefined4 *)0x0) {
      return 0xffffffff;
    }
    *puVar1 = param_1;
    puVar1[1] = param_2;
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_10036094);
    puVar1[2] = DAT_100360d4;
    DAT_100360d4 = puVar1;
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_10036094);
  }
  return 0;
}

