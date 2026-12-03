
undefined8 FUN_140001190(uint param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int iVar3;
  ulonglong uVar4;
  uint uVar5;
  
  FUN_140001850();
  iVar1 = FUN_140001000(param_1,2);
  uVar4 = FUN_140001010(param_1 + 4);
  iVar2 = FUN_140001130(FUN_140001210,param_1);
  iVar3 = FUN_140001140(param_1);
  uVar5 = iVar3 + iVar2 + (int)uVar4 + iVar1;
  uVar4 = (ulonglong)uVar5;
  FUN_140001f80("sum=%d\n",uVar4,param_3,param_4);
  if (100000 < (int)uVar5) {
                    /* WARNING: Subroutine does not return */
    FUN_140001160(uVar5 & 0xff,uVar4,param_3,param_4);
  }
  return 0;
}

