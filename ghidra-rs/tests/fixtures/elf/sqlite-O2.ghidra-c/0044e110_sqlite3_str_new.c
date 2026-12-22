
undefined1 (*) [16] sqlite3_str_new(long param_1)

{
  int iVar1;
  undefined1 (*pauVar2) [16];
  undefined4 uVar3;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    pauVar2 = (undefined1 (*) [16])sqlite3Malloc(0x20);
    if (pauVar2 != (undefined1 (*) [16])0x0) {
      uVar3 = 1000000000;
      if (param_1 != 0) {
        uVar3 = *(undefined4 *)(param_1 + 0x88);
      }
      *(undefined4 *)(pauVar2[1] + 4) = uVar3;
      *(undefined4 *)pauVar2[1] = 0;
      *(undefined4 *)(pauVar2[1] + 8) = 0;
      *(undefined2 *)(pauVar2[1] + 0xc) = 0;
      *pauVar2 = (undefined1  [16])0x0;
      return pauVar2;
    }
  }
  return (undefined1 (*) [16])sqlite3OomStr;
}

