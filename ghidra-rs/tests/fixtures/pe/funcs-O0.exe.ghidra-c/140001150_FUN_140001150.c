
undefined8 FUN_140001150(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  ulonglong uVar6;
  
  FUN_140001850();
  iVar1 = FUN_140001000(param_1,2);
  iVar2 = FUN_140001020(param_1 + 4);
  iVar3 = FUN_140001070(FUN_140001200,param_1);
  iVar4 = FUN_1400010a0(param_1);
  uVar5 = iVar1 + iVar2 + iVar3 + iVar4;
  uVar6 = (ulonglong)uVar5;
  FUN_140001f80("sum=%d\n",uVar6,param_3,param_4);
  if (100000 < (int)uVar5) {
    FUN_140001120(uVar5 & 0xff,uVar6,param_3,param_4);
  }
  return 0;
}

