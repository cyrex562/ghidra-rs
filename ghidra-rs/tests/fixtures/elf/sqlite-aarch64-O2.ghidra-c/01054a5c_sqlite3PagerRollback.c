
ulong sqlite3PagerRollback(long param_1)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  ulong uVar4;
  code *pcVar5;
  
  bVar1 = *(byte *)(param_1 + 0x15);
  if (bVar1 == 6) {
    uVar4 = (ulong)*(uint *)(param_1 + 0x30);
  }
  else if (bVar1 < 2) {
    uVar4 = 0;
  }
  else {
    if (*(long *)(param_1 + 0x120) == 0) {
      if ((bVar1 == 2) || (**(long **)(param_1 + 0x50) == 0)) {
        uVar4 = pager_end_transaction(param_1,0,0);
        if ((bVar1 != 2) && (*(char *)(param_1 + 0x13) == '\0')) {
          *(undefined4 *)(param_1 + 0x30) = 4;
          *(undefined1 *)(param_1 + 0x15) = 6;
          *(code **)(param_1 + 0x108) = getPageError;
          return uVar4;
        }
      }
      else {
        uVar4 = pager_playback(param_1,0);
      }
    }
    else {
      uVar2 = sqlite3PagerSavepoint(param_1,2,0xffffffff);
      uVar3 = pager_end_transaction(param_1,*(undefined1 *)(param_1 + 0x18),0);
      if (uVar2 != 0) {
        uVar3 = uVar2;
      }
      uVar4 = (ulong)uVar3;
    }
    uVar3 = (uint)uVar4;
    if (((uVar3 & 0xff) == 0xd) || ((uVar3 & 0xff) == 10)) {
      *(uint *)(param_1 + 0x30) = uVar3;
      *(undefined1 *)(param_1 + 0x15) = 6;
      if (uVar3 == 0) {
        if (*(char *)(param_1 + 0x1b) == '\0') {
          uVar4 = 0;
          pcVar5 = getPageNormal;
        }
        else {
          uVar4 = 0;
          pcVar5 = getPageMMap;
        }
      }
      else {
        pcVar5 = getPageError;
      }
      *(code **)(param_1 + 0x108) = pcVar5;
    }
  }
  return uVar4;
}

