
int entry(ulong param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  
  iVar1 = _leaf_add(param_1,2);
  iVar2 = _fact((int)param_1 + 4);
  iVar3 = _apply(0x100001800,param_1 & 0xffffffff);
  iVar4 = _classify(param_1 & 0xffffffff);
  uVar5 = iVar4 + iVar3 + iVar2 + iVar1;
  _printf("sum=%d\n",uVar5);
  if ((int)uVar5 < 0x186a1) {
    return 0;
  }
  uVar5 = uVar5 & 0xff;
  _die(uVar5);
  return uVar5 * 3;
}

