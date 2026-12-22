
long * sqlite3PagerLookup(long param_1,ulong param_2)

{
  int *piVar1;
  long lVar2;
  long *plVar3;
  
  lVar2 = (*DAT_004d9240)(*(undefined8 *)(*(long *)(param_1 + 0x118) + 0x40),param_2,0);
  if (lVar2 == 0) {
    return (long *)0x0;
  }
  plVar3 = *(long **)(lVar2 + 8);
  if (*plVar3 == 0) {
    plVar3 = (long *)pcacheFetchFinishWithInit
                               (*(long *)(param_1 + 0x118),param_2 & 0xffffffff,lVar2);
    return plVar3;
  }
  piVar1 = (int *)(*(long *)(param_1 + 0x118) + 0x18);
  *piVar1 = *piVar1 + 1;
  *(short *)((long)plVar3 + 0x36) = *(short *)((long)plVar3 + 0x36) + 1;
  return plVar3;
}

