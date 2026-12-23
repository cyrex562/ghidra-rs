
undefined8 unixShmUnmap(long param_1,int param_2)

{
  long *plVar1;
  int iVar2;
  long *plVar3;
  long *plVar4;
  long *plVar5;
  long lVar6;
  
  iVar2 = sqlite3Config;
  plVar5 = *(long **)(param_1 + 0x40);
  if (plVar5 != (long *)0x0) {
    lVar6 = *plVar5;
    plVar1 = (long *)(lVar6 + 0x38);
    do {
      plVar3 = plVar1;
      plVar4 = (long *)*plVar3;
      plVar1 = plVar4 + 1;
    } while (plVar4 != plVar5);
    *plVar3 = plVar5[1];
    if (iVar2 != 0) {
      iVar2 = (*DAT_01118580)(plVar5);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar5);
    iVar2 = *(int *)(lVar6 + 0x30);
    *(undefined8 *)(param_1 + 0x40) = 0;
    iVar2 = iVar2 + -1;
    *(int *)(lVar6 + 0x30) = iVar2;
    if (iVar2 == 0) {
      if ((param_2 != 0) && (-1 < *(int *)(lVar6 + 0x18))) {
        (*(code *)PTR_unlink_01118898)(*(undefined8 *)(lVar6 + 0x10));
      }
      unixShmPurge(param_1);
    }
  }
  return 0;
}

