
long * sqlite3VdbeCreate(long *param_1)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  
  lVar3 = *param_1;
  if (*(ushort *)(lVar3 + 0x19c) < 0x130) {
    if (*(int *)(lVar3 + 0x198) == 0) {
      *(int *)(lVar3 + 0x1ac) = *(int *)(lVar3 + 0x1ac) + 1;
    }
    else if (*(char *)(lVar3 + 99) != '\0') {
      return (long *)0x0;
    }
LAB_0103ffe0:
    plVar1 = (long *)dbMallocRawFinish(lVar3,0x130);
    if (plVar1 == (long *)0x0) {
      return (long *)0x0;
    }
  }
  else {
    plVar1 = *(long **)(lVar3 + 0x1c0);
    if (plVar1 == (long *)0x0) {
      plVar1 = *(long **)(lVar3 + 0x1b8);
      if (plVar1 == (long *)0x0) {
        *(int *)(lVar3 + 0x1b0) = *(int *)(lVar3 + 0x1b0) + 1;
        goto LAB_0103ffe0;
      }
      *(long *)(lVar3 + 0x1b8) = *plVar1;
    }
    else {
      *(long *)(lVar3 + 0x1c0) = *plVar1;
    }
    *(int *)(lVar3 + 0x1a8) = *(int *)(lVar3 + 0x1a8) + 1;
  }
  *plVar1 = lVar3;
  plVar1[0x13] = 0;
  plVar1[0x12] = 0;
  plVar1[0x15] = 0;
  plVar1[0x14] = 0;
  plVar1[0x17] = 0;
  plVar1[0x16] = 0;
  plVar1[0x19] = 0;
  plVar1[0x18] = 0;
  plVar1[0x1b] = 0;
  plVar1[0x1a] = 0;
  plVar1[0x1d] = 0;
  plVar1[0x1c] = 0;
  plVar1[0x1f] = 0;
  plVar1[0x1e] = 0;
  plVar1[0x21] = 0;
  plVar1[0x20] = 0;
  plVar1[0x23] = 0;
  plVar1[0x22] = 0;
  plVar1[0x25] = 0;
  plVar1[0x24] = 0;
  lVar2 = *(long *)(lVar3 + 8);
  if (lVar2 != 0) {
    *(long **)(lVar2 + 8) = plVar1;
  }
  plVar1[1] = 0;
  plVar1[2] = lVar2;
  *(long **)(lVar3 + 8) = plVar1;
  *(undefined4 *)((long)plVar1 + 0x24) = 0x16bceaa5;
  plVar1[3] = (long)param_1;
  param_1[2] = (long)plVar1;
  growOp3(plVar1,0x3f,0,1,0);
  return plVar1;
}

