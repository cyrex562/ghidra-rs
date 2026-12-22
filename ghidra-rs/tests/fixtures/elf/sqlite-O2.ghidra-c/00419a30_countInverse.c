
void countInverse(long param_1,int param_2,long *param_3)

{
  long *plVar1;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    plVar1 = (long *)createAggContext(param_1,8);
  }
  else {
    plVar1 = *(long **)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (((param_2 == 0) || (aType_70[*(ushort *)(*param_3 + 8) & 0x3f] != '\x05')) &&
     (plVar1 != (long *)0x0)) {
    *plVar1 = *plVar1 + -1;
  }
  return;
}

