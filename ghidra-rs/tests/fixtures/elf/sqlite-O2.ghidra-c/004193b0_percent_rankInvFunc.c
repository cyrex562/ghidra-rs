
void percent_rankInvFunc(long param_1)

{
  long *plVar1;
  long lVar2;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    lVar2 = createAggContext(param_1,0x18);
    *(long *)(lVar2 + 8) = *(long *)(lVar2 + 8) + 1;
    return;
  }
  plVar1 = (long *)(*(long *)(*(long *)(param_1 + 0x10) + 0x10) + 8);
  *plVar1 = *plVar1 + 1;
  return;
}

