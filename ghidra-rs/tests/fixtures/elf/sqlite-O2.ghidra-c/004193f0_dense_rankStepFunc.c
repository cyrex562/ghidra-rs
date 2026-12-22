
void dense_rankStepFunc(long param_1)

{
  long lVar1;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    lVar1 = createAggContext(param_1,0x18);
    if (lVar1 != 0) {
      *(undefined8 *)(lVar1 + 8) = 1;
    }
    return;
  }
  lVar1 = *(long *)(*(long *)(param_1 + 0x10) + 0x10);
  if (lVar1 == 0) {
    return;
  }
  *(undefined8 *)(lVar1 + 8) = 1;
  return;
}

