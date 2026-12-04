
undefined8 * FUN_140054cc0(undefined4 param_1)

{
  undefined8 *puVar1;
  
  FUN_140054a30(0);
  if (DAT_140073578 == (undefined8 *)0x0) {
    if (((longlong)(PTR_DAT_140072118 + -0x1400735f0) >> 3) + 5U < 0x121) {
      puVar1 = (undefined8 *)PTR_DAT_140072118;
      PTR_DAT_140072118 = PTR_DAT_140072118 + 0x28;
    }
    else {
      puVar1 = malloc(0x28);
      if (puVar1 == (undefined8 *)0x0) {
        return (undefined8 *)0x0;
      }
    }
    puVar1[1] = 0x200000001;
  }
  else {
    puVar1 = DAT_140073578;
    DAT_140073578 = (undefined8 *)*DAT_140073578;
  }
  if (DAT_140073500 == 2) {
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140073510);
  }
  puVar1[2] = 0x100000000;
  *(undefined4 *)(puVar1 + 3) = param_1;
  return puVar1;
}

