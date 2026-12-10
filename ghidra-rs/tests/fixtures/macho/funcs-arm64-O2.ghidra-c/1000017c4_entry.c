
int entry(undefined8 param_1)

{
  uint param1;
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  
  iVar1 = _leaf_add(param_1,2);
  iVar2 = _fact((int)param_1 + 4);
  iVar3 = _apply(0x10000184c,param_1);
  iVar4 = _classify(param_1);
  param1 = iVar2 + iVar1 + iVar3 + iVar4;
  _printf("sum=%d\n",param1);
  if ((int)param1 < 0x186a1) {
    return 0;
  }
  iVar1 = _die(param1 & 0xff);
  return iVar1 * 3;
}

