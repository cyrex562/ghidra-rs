
undefined8 * FUN_140052270(undefined4 param_1)

{
  undefined8 *puVar1;
  
  FUN_140051fe0(0);
  if (DAT_140070578 == (undefined8 *)0x0) {
    if (((longlong)(PTR_DAT_14006f118 + -0x1400705f0) >> 3) + 5U < 0x121) {
      puVar1 = (undefined8 *)PTR_DAT_14006f118;
      PTR_DAT_14006f118 = PTR_DAT_14006f118 + 0x28;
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
    puVar1 = DAT_140070578;
    DAT_140070578 = (undefined8 *)*DAT_140070578;
  }
  if (DAT_140070500 == 2) {
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140070510);
  }
  puVar1[2] = 0x100000000;
  *(undefined4 *)(puVar1 + 3) = param_1;
  return puVar1;
}

