
void whereLoopClearUnion(undefined8 param_1,long param_2)

{
  uint uVar1;
  long lVar2;
  
  uVar1 = *(uint *)(param_2 + 0x28);
  if ((uVar1 & 0x4400) == 0) {
    return;
  }
  if (((uVar1 & 0x400) == 0) || (*(char *)(param_2 + 0x1c) == '\0')) {
    if (((uVar1 & 0x4000) != 0) && (lVar2 = *(long *)(param_2 + 0x20), lVar2 != 0)) {
      if (*(long *)(lVar2 + 0x20) != 0) {
        sqlite3DbFreeNN(param_1,*(long *)(lVar2 + 0x20));
        lVar2 = *(long *)(param_2 + 0x20);
      }
      sqlite3DbFreeNN(param_1,lVar2);
      *(undefined8 *)(param_2 + 0x20) = 0;
    }
  }
  else {
    sqlite3_free(*(undefined8 *)(param_2 + 0x20));
    *(undefined1 *)(param_2 + 0x1c) = 0;
    *(undefined8 *)(param_2 + 0x20) = 0;
  }
  return;
}

