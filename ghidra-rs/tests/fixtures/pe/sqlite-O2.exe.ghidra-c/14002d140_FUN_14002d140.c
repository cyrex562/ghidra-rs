
uint FUN_14002d140(longlong param_1)

{
  undefined8 *puVar1;
  char cVar2;
  longlong lVar3;
  uint uVar4;
  int iVar5;
  longlong *plVar6;
  
  cVar2 = *(char *)(param_1 + 0x55);
  FUN_14002d200(param_1);
  if (cVar2 == '\0') {
    *(ulonglong *)(param_1 + 0x48) = (ulonglong)*(uint *)(param_1 + 0x40);
    plVar6 = (longlong *)FUN_140002c10((ulonglong)*(uint *)(param_1 + 0x40) + 0x11);
    if (plVar6 == (longlong *)0x0) {
      return 7;
    }
    uVar4 = FUN_14002d250(param_1,0,(ulonglong)*(uint *)(param_1 + 0x48),plVar6,0);
    if (uVar4 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar5 = (*DAT_14011ca60)(plVar6);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(plVar6);
      return uVar4;
    }
    lVar3 = *(longlong *)(param_1 + 0x48);
    puVar1 = (undefined8 *)((longlong)plVar6 + lVar3);
    *puVar1 = 0;
    puVar1[1] = 0;
    *(undefined1 *)((longlong)plVar6 + lVar3 + 0x10) = 0;
    *(longlong **)(param_1 + 0x18) = plVar6;
  }
  else {
    *(undefined8 *)(param_1 + 0x48) = *(undefined8 *)(param_1 + 0x30);
  }
  return 0;
}

