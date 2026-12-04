
undefined8 FUN_140002b20(longlong param_1,longlong param_2,longlong param_3)

{
  longlong lVar1;
  
  if (param_3 != 0) {
    lVar1 = 0;
    do {
      if (*(char *)(param_1 + lVar1) != *(char *)(param_2 + lVar1)) {
        return 1;
      }
      lVar1 = lVar1 + 1;
    } while (param_3 != lVar1);
  }
  return 0;
}

