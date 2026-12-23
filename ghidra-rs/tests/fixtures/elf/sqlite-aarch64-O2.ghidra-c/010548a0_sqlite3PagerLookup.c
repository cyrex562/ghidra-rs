
void sqlite3PagerLookup(long param_1,ulong param_2)

{
  short sVar1;
  long lVar2;
  long *plVar3;
  long lVar4;
  
  lVar2 = (*DAT_01118628)(*(undefined8 *)(*(long *)(param_1 + 0x118) + 0x40),param_2,0);
  if (lVar2 != 0) {
    plVar3 = *(long **)(lVar2 + 8);
    lVar4 = *(long *)(param_1 + 0x118);
    if (*plVar3 == 0) {
      pcacheFetchFinishWithInit(lVar4,param_2 & 0xffffffff,lVar2);
      return;
    }
    sVar1 = *(short *)((long)plVar3 + 0x36);
    *(int *)(lVar4 + 0x18) = *(int *)(lVar4 + 0x18) + 1;
    *(short *)((long)plVar3 + 0x36) = sVar1 + 1;
  }
  return;
}

