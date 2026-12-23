
void percent_rankStepFunc(long param_1)

{
  long lVar1;
  
  if ((*(ushort *)(*(long *)(param_1 + 0x10) + 8) >> 0xd & 1) == 0) {
    lVar1 = createAggContext(param_1,0x18);
  }
  else {
    lVar1 = *(long *)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (lVar1 != 0) {
    *(long *)(lVar1 + 0x10) = *(long *)(lVar1 + 0x10) + 1;
  }
  return;
}

