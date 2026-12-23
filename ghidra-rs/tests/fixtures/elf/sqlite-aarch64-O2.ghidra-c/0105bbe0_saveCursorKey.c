
ulong saveCursorKey(long param_1)

{
  undefined8 *puVar1;
  char cVar2;
  int iVar3;
  ulong uVar4;
  long lVar5;
  
  cVar2 = *(char *)(param_1 + 0x55);
  getCellInfo();
  if (cVar2 == '\0') {
    *(ulong *)(param_1 + 0x48) = (ulong)*(uint *)(param_1 + 0x40);
    lVar5 = sqlite3Malloc((ulong)*(uint *)(param_1 + 0x40) + 0x11);
    if (lVar5 == 0) {
      uVar4 = 7;
    }
    else {
      uVar4 = accessPayload(param_1,0,*(undefined4 *)(param_1 + 0x48),lVar5,0);
      if ((int)uVar4 == 0) {
        puVar1 = (undefined8 *)(lVar5 + *(long *)(param_1 + 0x48));
        *puVar1 = 0;
        puVar1[1] = 0;
        *(undefined1 *)(puVar1 + 2) = 0;
        *(long *)(param_1 + 0x18) = lVar5;
      }
      else {
        uVar4 = uVar4 & 0xffffffff;
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(lVar5);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar5);
      }
    }
  }
  else {
    uVar4 = 0;
    *(undefined8 *)(param_1 + 0x48) = *(undefined8 *)(param_1 + 0x30);
  }
  return uVar4;
}

