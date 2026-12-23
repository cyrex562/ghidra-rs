
int sqlite3BtreeUpdateMeta(undefined8 *param_1,int param_2,undefined4 param_3)

{
  long lVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  
  lVar1 = param_1[1];
  *(undefined8 *)(lVar1 + 8) = *param_1;
  lVar3 = *(long *)(*(long *)(lVar1 + 0x18) + 0x70);
  lVar5 = *(long *)(*(long *)(lVar1 + 0x18) + 0x50);
  lVar4 = *(long *)(lVar3 + 0x28);
  if (((*(byte *)(lVar3 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar4 + 0x20) < *(uint *)(lVar3 + 0x30))) {
    if (*(int *)(lVar4 + 0x30) != 0) {
      return *(int *)(lVar4 + 0x30);
    }
    if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
      iVar2 = pagerWriteLargeSector();
    }
    else {
      iVar2 = pager_write();
    }
  }
  else {
    if (*(int *)(lVar4 + 0x80) == 0) goto LAB_01039fb8;
    iVar2 = subjournalPageIfRequired();
  }
  if (iVar2 != 0) {
    return iVar2;
  }
LAB_01039fb8:
  auVar6._4_4_ = param_3;
  auVar6._0_4_ = param_3;
  auVar6._8_4_ = param_3;
  auVar6._12_4_ = param_3;
  auVar7._8_8_ = 0xfffffff8;
  auVar7._0_8_ = 0xfffffff0ffffffe8;
  auVar7 = NEON_ushl(auVar6,auVar7,4);
  *(uint *)(lVar5 + (param_2 << 2) + 0x24) =
       CONCAT13(auVar7[0xc],CONCAT12(auVar7[8],CONCAT11(auVar7[4],auVar7[0])));
  if (param_2 == 7) {
    *(char *)(lVar1 + 0x22) = (char)param_3;
  }
  return 0;
}

