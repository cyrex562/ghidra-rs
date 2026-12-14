
long main(undefined8 param_1)

{
  ulong uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  
  gp = &__global_pointer_;
  iVar2 = leaf_add(param_1,2);
  iVar3 = fact((long)((int)param_1 + 4));
  iVar4 = apply(triple,param_1);
  iVar5 = classify(param_1);
  uVar1 = (ulong)(iVar3 + iVar2 + iVar5 + iVar4);
  FUN_ram_01001870("sum=%d\n",uVar1);
  if ((long)uVar1 < 0x186a1) {
    return 0;
  }
  iVar2 = die(uVar1 & 0xff);
  return (long)(iVar2 * 3);
}

