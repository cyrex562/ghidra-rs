
long die(undefined8 param_1)

{
  ulong uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined8 uVar6;
  
  gp = &__global_pointer_;
  FUN_ram_01001870("dying with %d\n",param_1);
  uVar6 = FUN_ram_01001880(param_1);
  iVar2 = leaf_add(uVar6,2);
  iVar3 = fact((long)((int)uVar6 + 4));
  iVar4 = apply(triple,uVar6);
  iVar5 = classify(uVar6);
  uVar1 = (ulong)(iVar3 + iVar2 + iVar5 + iVar4);
  FUN_ram_01001870("sum=%d\n",uVar1);
  if ((long)uVar1 < 0x186a1) {
    return 0;
  }
  iVar2 = die(uVar1 & 0xff);
  return (long)(iVar2 * 3);
}

