
undefined4 valueBytes(long param_1)

{
  undefined4 uVar1;
  long lVar2;
  
  lVar2 = valueToText();
  uVar1 = 0;
  if (lVar2 != 0) {
    uVar1 = *(undefined4 *)(param_1 + 0xc);
  }
  return uVar1;
}

