
void rankStepFunc(long param_1)

{
  long lVar1;
  long *plVar2;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    plVar2 = (long *)createAggContext(param_1,0x18);
  }
  else {
    plVar2 = *(long **)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (plVar2 != (long *)0x0) {
    lVar1 = plVar2[1];
    plVar2[1] = lVar1 + 1;
    if (*plVar2 == 0) {
      *plVar2 = lVar1 + 1;
    }
  }
  return;
}

