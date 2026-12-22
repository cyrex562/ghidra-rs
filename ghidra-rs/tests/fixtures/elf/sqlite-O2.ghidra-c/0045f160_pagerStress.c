
undefined8 pagerStress(long param_1,long param_2)

{
  undefined8 uVar1;
  
  if (*(int *)(param_1 + 0x30) != 0) {
    return 0;
  }
  if (*(byte *)(param_1 + 0x19) == 0) {
    *(int *)(param_1 + 0xfc) = *(int *)(param_1 + 0xfc) + 1;
    *(undefined8 *)(param_2 + 0x20) = 0;
    if (*(long *)(param_1 + 0x120) == 0) {
      if ((*(byte *)(param_2 + 0x34) & 8) == 0) goto LAB_0045f1e7;
LAB_0045f250:
      uVar1 = pager_wait_on_lock(param_1,4);
      if (((int)uVar1 != 0) || (uVar1 = syncJournal_part_0(param_1,1), (int)uVar1 != 0))
      goto LAB_0045f1b2;
      goto LAB_0045f1ed;
    }
LAB_0045f1a6:
    uVar1 = subjournalPageIfRequired(param_2);
    if ((int)uVar1 != 0) goto LAB_0045f1b2;
    uVar1 = pagerWalFrames(param_1,param_2,0,0);
  }
  else {
    if ((*(byte *)(param_1 + 0x19) & 3) != 0) {
      return 0;
    }
    if ((*(byte *)(param_2 + 0x34) & 8) != 0) {
      return 0;
    }
    *(int *)(param_1 + 0xfc) = *(int *)(param_1 + 0xfc) + 1;
    *(undefined8 *)(param_2 + 0x20) = 0;
    if (*(long *)(param_1 + 0x120) != 0) goto LAB_0045f1a6;
LAB_0045f1e7:
    if (*(char *)(param_1 + 0x15) == '\x03') goto LAB_0045f250;
LAB_0045f1ed:
    uVar1 = pager_write_pagelist(param_1,param_2);
  }
  if ((int)uVar1 == 0) {
    sqlite3PcacheMakeClean(param_2);
    return 0;
  }
LAB_0045f1b2:
  if (((char)uVar1 == '\r') || (((uint)uVar1 & 0xff) == 10)) {
    *(uint *)(param_1 + 0x30) = (uint)uVar1;
    *(undefined1 *)(param_1 + 0x15) = 6;
    *(code **)(param_1 + 0x108) = getPageError;
    return uVar1;
  }
  return uVar1;
}

