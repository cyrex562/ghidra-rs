
undefined8 FUN_14000fa80(longlong param_1,longlong param_2)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)(param_2 + 0x10);
  if (param_2 == 0) {
    puVar1 = (undefined8 *)(param_1 + 8);
  }
  return *puVar1;
}

