
undefined8 die(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined1 uStack_44;
  
  gp = &__global_pointer_;
  FUN_ram_010019b0("dying with %d\n",(long)param_1);
  iVar1 = FUN_ram_010019c0((long)param_1);
  iVar2 = leaf_add((long)iVar1,2);
  iVar3 = fact((long)(iVar1 + 4));
  iVar4 = apply(triple,(long)iVar1);
  iVar1 = classify((long)iVar1);
  iVar1 = iVar2 + iVar3 + iVar4 + iVar1;
  FUN_ram_010019b0("sum=%d\n",(long)iVar1);
  if (100000 < iVar1) {
    uStack_44 = (undefined1)iVar1;
    die(uStack_44);
  }
  return 0;
}

