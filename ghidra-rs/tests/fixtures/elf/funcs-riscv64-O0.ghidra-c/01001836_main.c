
undefined8 main(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined1 local_24;
  
  iVar1 = leaf_add((long)param_1,2);
  iVar2 = fact((long)(param_1 + 4));
  iVar3 = apply(triple,(long)param_1);
  iVar4 = classify((long)param_1);
  iVar4 = iVar1 + iVar2 + iVar3 + iVar4;
  FUN_ram_010019b0("sum=%d\n",(long)iVar4);
  if (100000 < iVar4) {
    local_24 = (undefined1)iVar4;
    die(local_24);
  }
  return 0;
}

