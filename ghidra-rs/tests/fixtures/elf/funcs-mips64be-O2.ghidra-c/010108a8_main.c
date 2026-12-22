
int main(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  
  iVar1 = leaf_add(param_1,2);
  iVar2 = fact((int)param_1 + 4);
  iVar3 = apply(triple,param_1);
  iVar4 = classify(param_1);
  uVar5 = iVar2 + iVar1 + iVar3 + iVar4;
  printf("sum=%d\n",uVar5);
  if ((int)uVar5 < 0x186a1) {
    return 0;
  }
  uVar5 = uVar5 & 0xff;
  die(uVar5);
  return uVar5 * 3;
}

