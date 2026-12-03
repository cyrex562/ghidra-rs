
undefined4 main(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint param1;
  
  iVar1 = leaf_add(param_1,2);
  iVar2 = fact(param_1 + 4);
  iVar3 = apply(DAT_00027e10 + 0x27da8,param_1);
  iVar4 = classify(param_1);
  param1 = iVar1 + iVar2 + iVar3 + iVar4;
  printf((char *)(DAT_00027e0c + 0x27de0),param1);
  if (DAT_00027e08 < (int)param1) {
    die(param1 & 0xff);
  }
  return 0;
}

