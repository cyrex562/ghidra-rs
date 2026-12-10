
undefined8 entry(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint param1;
  
  iVar1 = _leaf_add(param_1,2);
  iVar2 = _fact(param_1 + 4);
  iVar3 = _apply(_triple,param_1);
  iVar4 = _classify(param_1);
  param1 = iVar1 + iVar2 + iVar3 + iVar4;
  _printf("sum=%d\n",param1);
  if (100000 < (int)param1) {
    _die(param1 & 0xff);
  }
  return 0;
}

