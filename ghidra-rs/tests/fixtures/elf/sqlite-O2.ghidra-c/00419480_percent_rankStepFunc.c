
void percent_rankStepFunc(long param_1)

{
  long *plVar1;
  long lVar2;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    lVar2 = createAggContext(param_1,0x18);
    if (lVar2 != 0) {
      *(long *)(lVar2 + 0x10) = *(long *)(lVar2 + 0x10) + 1;
    }
    return;
  }
  lVar2 = *(long *)(*(long *)(param_1 + 0x10) + 0x10);
  if (lVar2 == 0) {
    return;
  }
  plVar1 = (long *)(lVar2 + 0x10);
  *plVar1 = *plVar1 + 1;
  return;
}

