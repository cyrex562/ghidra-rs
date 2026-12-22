
long die(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  ulong uVar6;
  
  FUN_ram_01010930("dying with %d\n",param_1);
  uVar5 = FUN_ram_01010940(param_1);
  iVar1 = leaf_add(uVar5,2);
  iVar2 = fact((long)((int)uVar5 + 4));
  iVar3 = apply(triple,uVar5);
  iVar4 = classify(uVar5);
  uVar6 = (ulong)(iVar2 + iVar1 + iVar3 + iVar4);
  FUN_ram_01010930("sum=%d\n",uVar6);
  if ((long)uVar6 < 0x186a1) {
    return 0;
  }
  iVar1 = die(uVar6 & 0xff);
  return (long)(iVar1 * 3);
}

