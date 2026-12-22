
uint sqlite3PagerRollback(long param_1)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  
  bVar1 = *(byte *)(param_1 + 0x15);
  if (bVar1 == 6) {
    return *(uint *)(param_1 + 0x30);
  }
  if (bVar1 < 2) {
    return 0;
  }
  if (*(long *)(param_1 + 0x120) == 0) {
    if ((**(long **)(param_1 + 0x50) == 0) || (bVar1 == 2)) {
      uVar2 = pager_end_transaction(param_1,0,0);
      if ((*(char *)(param_1 + 0x13) == '\0') && (bVar1 != 2)) {
        *(undefined4 *)(param_1 + 0x30) = 4;
        *(undefined1 *)(param_1 + 0x15) = 6;
        *(code **)(param_1 + 0x108) = getPageError;
        return uVar2;
      }
    }
    else {
      uVar2 = pager_playback(param_1,0);
    }
  }
  else {
    uVar2 = *(uint *)(param_1 + 0x30);
    if (uVar2 == 0) {
      uVar2 = sqlite3PagerSavepoint_part_0(param_1,2,0xffffffff);
      uVar3 = pager_end_transaction(param_1,*(undefined1 *)(param_1 + 0x18),0);
      if (uVar2 == 0) {
        uVar2 = uVar3;
      }
    }
    else {
      pager_end_transaction(param_1,*(undefined1 *)(param_1 + 0x18),0);
    }
  }
  if (((char)uVar2 == '\r') || ((uVar2 & 0xff) == 10)) {
    *(uint *)(param_1 + 0x30) = uVar2;
    *(code **)(param_1 + 0x108) = getPageError;
    *(undefined1 *)(param_1 + 0x15) = 6;
    return uVar2;
  }
  return uVar2;
}

