
undefined8 main(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined1 local_24;
  
  iVar1 = leaf_add(param_1,2);
  iVar2 = fact(param_1 + 4);
  iVar3 = apply(triple,param_1);
  iVar4 = classify(param_1);
  iVar4 = iVar1 + iVar2 + iVar3 + iVar4;
  printf("sum=%d\n",iVar4);
  if (iVar4 + -100000 != 0 && 99999 < iVar4) {
    local_24 = (undefined1)iVar4;
    die(iVar4 + -100000,local_24);
  }
  return 0;
}

