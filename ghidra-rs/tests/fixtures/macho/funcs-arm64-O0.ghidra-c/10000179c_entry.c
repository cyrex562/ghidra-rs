
undefined8 entry(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined1 local_24;
  
  iVar1 = _leaf_add(param_1,2);
  iVar2 = _fact(param_1 + 4);
  iVar3 = _apply(_triple,param_1);
  iVar4 = _classify(param_1);
  iVar4 = iVar1 + iVar2 + iVar3 + iVar4;
  _printf("sum=%d\n",iVar4);
  if (iVar4 + -100000 != 0 && 99999 < iVar4) {
    local_24 = (undefined1)iVar4;
    _die(iVar4 + -100000,local_24);
  }
  return 0;
}

