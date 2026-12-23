
void dense_rankStepFunc(long param_1)

{
  long lVar1;
  
  if ((*(ushort *)(*(long *)(param_1 + 0x10) + 8) >> 0xd & 1) == 0) {
    lVar1 = createAggContext(param_1,0x18);
  }
  else {
    lVar1 = *(long *)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (lVar1 != 0) {
    *(undefined8 *)(lVar1 + 8) = 1;
  }
  return;
}

