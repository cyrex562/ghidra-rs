
ulong sqlite3BtreeSetVersion(long param_1,uint param_2)

{
  ulong uVar1;
  ushort uVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  
  lVar5 = *(long *)(param_1 + 8);
  uVar2 = 0x20;
  if (param_2 != 1) {
    uVar2 = 0;
  }
  *(ushort *)(lVar5 + 0x28) = *(ushort *)(lVar5 + 0x28) & 0xffdf | uVar2;
  uVar1 = sqlite3BtreeBeginTrans(param_1,0,0);
  if ((int)uVar1 != 0) goto LAB_0103a200;
  lVar6 = *(long *)(*(long *)(lVar5 + 0x18) + 0x50);
  if ((param_2 == *(byte *)(lVar6 + 0x12)) && (param_2 == *(byte *)(lVar6 + 0x13))) {
    uVar1 = 0;
    goto LAB_0103a200;
  }
  uVar1 = sqlite3BtreeBeginTrans(param_1,2,0);
  if ((int)uVar1 != 0) goto LAB_0103a200;
  lVar3 = *(long *)(*(long *)(lVar5 + 0x18) + 0x70);
  lVar4 = *(long *)(lVar3 + 0x28);
  if (((*(ushort *)(lVar3 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar4 + 0x20) < *(uint *)(lVar3 + 0x30))) {
    uVar1 = (ulong)*(uint *)(lVar4 + 0x30);
    if (*(uint *)(lVar4 + 0x30) != 0) goto LAB_0103a200;
    if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
      uVar1 = pagerWriteLargeSector();
    }
    else {
      uVar1 = pager_write(lVar3);
    }
LAB_0103a1f0:
    if ((int)uVar1 != 0) goto LAB_0103a200;
  }
  else if (*(int *)(lVar4 + 0x80) != 0) {
    uVar1 = subjournalPageIfRequired(lVar3);
    goto LAB_0103a1f0;
  }
  uVar1 = 0;
  *(char *)(lVar6 + 0x12) = (char)param_2;
  *(char *)(lVar6 + 0x13) = (char)param_2;
LAB_0103a200:
  *(ushort *)(lVar5 + 0x28) = *(ushort *)(lVar5 + 0x28) & 0xffdf;
  return uVar1;
}

