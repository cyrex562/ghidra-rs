
undefined8 memjrnlClose(long param_1)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  
  puVar2 = *(undefined8 **)(param_1 + 0x10);
  while (puVar2 != (undefined8 *)0x0) {
    puVar1 = (undefined8 *)*puVar2;
    sqlite3_free(puVar2);
    puVar2 = puVar1;
  }
  return 0;
}

