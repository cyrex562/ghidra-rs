
undefined8 main(ulong param_1)

{
  uint param1;
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  
  iVar1 = leaf_add(param_1,2);
  iVar2 = fact((int)param_1 + 4);
  iVar3 = apply(triple,param_1 & 0xffffffff);
  iVar4 = classify(param_1 & 0xffffffff);
  param1 = iVar2 + iVar1 + iVar3 + iVar4;
  printf("sum=%d\n",param1);
  if (100000 < (int)param1) {
                    /* WARNING: Subroutine does not return */
    die(param1 & 0xff);
  }
  return 0;
}

