
void row_numberStepFunc(long param_1)

{
  long *plVar1;
  
  if ((*(ushort *)(*(long *)(param_1 + 0x10) + 8) >> 0xd & 1) == 0) {
    plVar1 = (long *)createAggContext(param_1,8);
  }
  else {
    plVar1 = *(long **)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (plVar1 != (long *)0x0) {
    *plVar1 = *plVar1 + 1;
  }
  return;
}

