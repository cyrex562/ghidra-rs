
undefined8 unixShmUnmap(long param_1,int param_2)

{
  int *piVar1;
  long *plVar2;
  long lVar3;
  long *plVar4;
  long *plVar5;
  
  plVar2 = *(long **)(param_1 + 0x40);
  if (plVar2 != (long *)0x0) {
    lVar3 = *plVar2;
    plVar4 = *(long **)(lVar3 + 0x38);
    if (plVar2 == *(long **)(lVar3 + 0x38)) {
      plVar5 = (long *)(lVar3 + 0x38);
    }
    else {
      do {
        plVar5 = plVar4;
        plVar4 = (long *)plVar5[1];
      } while (plVar2 != plVar4);
      plVar5 = plVar5 + 1;
    }
    *plVar5 = plVar2[1];
    sqlite3_free();
    *(undefined8 *)(param_1 + 0x40) = 0;
    piVar1 = (int *)(lVar3 + 0x30);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 == 0) {
      if ((param_2 != 0) && (-1 < *(int *)(lVar3 + 0x18))) {
        (*(code *)PTR_unlink_004db388)(*(undefined8 *)(lVar3 + 0x10));
      }
      unixShmPurge(param_1);
    }
  }
  return 0;
}

