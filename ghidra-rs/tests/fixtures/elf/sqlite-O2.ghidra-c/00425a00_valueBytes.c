
undefined4 valueBytes(long param_1,undefined1 param_2)

{
  long lVar1;
  
  lVar1 = valueToText(param_1,param_2);
  if (lVar1 == 0) {
    return 0;
  }
  return *(undefined4 *)(param_1 + 0xc);
}

