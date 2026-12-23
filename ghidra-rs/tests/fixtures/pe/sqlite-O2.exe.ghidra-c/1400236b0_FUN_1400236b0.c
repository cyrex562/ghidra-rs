
undefined8 FUN_1400236b0(longlong param_1)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  int iVar3;
  
  puVar2 = *(undefined8 **)(param_1 + 0x10);
  while (puVar2 != (undefined8 *)0x0) {
    puVar1 = (undefined8 *)*puVar2;
    if (DAT_14011ca28 != 0) {
      iVar3 = (*DAT_14011ca60)(puVar2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar2);
    puVar2 = puVar1;
  }
  return 0;
}

