
long main(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  ulong uVar5;
  
  iVar1 = leaf_add(param_1,2);
  iVar2 = fact((long)((int)param_1 + 4));
  iVar3 = apply(triple,param_1);
  iVar4 = classify(param_1);
  uVar5 = (ulong)(iVar2 + iVar1 + iVar3 + iVar4);
  FUN_ram_01010930("sum=%d\n",uVar5);
  if ((long)uVar5 < 0x186a1) {
    return 0;
  }
  iVar1 = die(uVar5 & 0xff);
  return (long)(iVar1 * 3);
}

