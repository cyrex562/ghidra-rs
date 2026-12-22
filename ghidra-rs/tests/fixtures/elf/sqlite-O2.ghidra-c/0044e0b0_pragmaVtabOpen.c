
undefined8 pragmaVtabOpen(undefined8 param_1,long *param_2)

{
  int iVar1;
  undefined8 *puVar2;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    puVar2 = (undefined8 *)sqlite3Malloc(0x28);
    if (puVar2 != (undefined8 *)0x0) {
      *puVar2 = param_1;
      *(undefined1 (*) [16])(puVar2 + 1) = (undefined1  [16])0x0;
      *(undefined1 (*) [16])(puVar2 + 3) = (undefined1  [16])0x0;
      *param_2 = (long)puVar2;
      return 0;
    }
  }
  return 7;
}

