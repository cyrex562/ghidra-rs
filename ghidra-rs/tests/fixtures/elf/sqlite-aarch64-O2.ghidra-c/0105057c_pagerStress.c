
uint pagerStress(long param_1,undefined8 *param_2)

{
  int iVar1;
  uint uVar2;
  long *plVar3;
  long lVar4;
  long lVar5;
  
  if ((*(int *)(param_1 + 0x30) != 0) ||
     ((*(byte *)(param_1 + 0x19) != 0 &&
      (((*(byte *)(param_1 + 0x19) & 3) != 0 || ((*(ushort *)((long)param_2 + 0x34) >> 3 & 1) != 0))
      )))) {
    return 0;
  }
  iVar1 = *(int *)(param_1 + 0xfc);
  lVar4 = *(long *)(param_1 + 0x120);
  param_2[4] = 0;
  *(int *)(param_1 + 0xfc) = iVar1 + 1;
  if (lVar4 == 0) {
    if ((((*(ushort *)((long)param_2 + 0x34) >> 3 & 1) != 0) ||
        (*(char *)(param_1 + 0x15) == '\x03')) && (uVar2 = syncJournal(param_1,1), uVar2 != 0))
    goto LAB_0105064c;
    uVar2 = pager_write_pagelist();
  }
  else {
    uVar2 = subjournalPageIfRequired(param_2);
    if (uVar2 != 0) goto LAB_0105064c;
    uVar2 = pagerWalFrames(param_1,param_2,0,0);
  }
  if (uVar2 != 0) {
LAB_0105064c:
    if (((uVar2 & 0xff) == 0xd) || ((uVar2 & 0xff) == 10)) {
      *(uint *)(param_1 + 0x30) = uVar2;
      *(undefined1 *)(param_1 + 0x15) = 6;
      *(code **)(param_1 + 0x108) = getPageError;
    }
    return uVar2;
  }
  plVar3 = (long *)param_2[3];
  lVar4 = param_2[8];
  if ((undefined8 *)plVar3[2] == param_2) {
    plVar3[2] = lVar4;
  }
  lVar5 = param_2[7];
  if (lVar5 == 0) {
    plVar3[1] = lVar4;
    if (lVar4 == 0) {
      *plVar3 = 0;
      *(undefined1 *)((long)plVar3 + 0x2d) = 2;
      goto LAB_010506b8;
    }
  }
  else {
    *(long *)(lVar5 + 0x40) = lVar4;
    if (lVar4 == 0) {
      *plVar3 = lVar5;
      goto LAB_010506b8;
    }
  }
  *(long *)(lVar4 + 0x38) = lVar5;
LAB_010506b8:
  *(ushort *)((long)param_2 + 0x34) = *(ushort *)((long)param_2 + 0x34) & 0xfff0 | 1;
  if ((*(short *)((long)param_2 + 0x36) == 0) && (*(char *)((long)plVar3 + 0x2c) != '\0')) {
    (*DAT_01118630)(plVar3[8],*param_2,0);
  }
  return 0;
}

