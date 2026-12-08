
undefined8 FUN_140001160(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined8 uVar4;
  uint uVar5;
  ulonglong uVar6;
  
  iVar1 = FUN_140001000(param_1,2);
  iVar2 = FUN_140001020(param_1 + 4);
  iVar3 = FUN_140001080(&LAB_140001070,param_1);
  uVar4 = FUN_1400010a0(param_1);
  uVar5 = iVar1 + iVar2 + iVar3 + (int)uVar4;
  uVar6 = (ulonglong)uVar5;
  FUN_140001260(s_sum__d_140003010,uVar6,param_3,param_4);
  if (100000 < (int)uVar5) {
    FUN_140001130(uVar5 & 0xff,uVar6,param_3,param_4);
  }
  return 0;
}

