
int saveCursorKey(long param_1)

{
  int iVar1;
  long lVar2;
  undefined1 (*pauVar3) [16];
  
  if (*(char *)(param_1 + 0x55) == '\0') {
    getCellInfo();
    *(ulong *)(param_1 + 0x48) = (ulong)*(uint *)(param_1 + 0x40);
    lVar2 = sqlite3Malloc((ulong)*(uint *)(param_1 + 0x40) + 0x11);
    if (lVar2 == 0) {
      return 7;
    }
    iVar1 = accessPayload(param_1,0,*(undefined4 *)(param_1 + 0x48),lVar2,0);
    if (iVar1 != 0) {
      sqlite3_free(lVar2);
      return iVar1;
    }
    pauVar3 = (undefined1 (*) [16])(*(long *)(param_1 + 0x48) + lVar2);
    pauVar3[1][0] = 0;
    *pauVar3 = (undefined1  [16])0x0;
    *(long *)(param_1 + 0x18) = lVar2;
  }
  else {
    getCellInfo();
    *(undefined8 *)(param_1 + 0x48) = *(undefined8 *)(param_1 + 0x30);
  }
  return 0;
}

