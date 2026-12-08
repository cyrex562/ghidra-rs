
undefined8 FUN_1400010f0(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  ulonglong uVar6;
  uint uVar7;
  
  iVar2 = FUN_140001010(&LAB_1400011c0,param_1);
  iVar3 = FUN_1400010b0(param_1 + 4);
  iVar4 = FUN_1400010e0(param_1,2);
  uVar5 = FUN_140001020(param_1);
  uVar7 = iVar2 + iVar3 + iVar4 + (int)uVar5;
  uVar6 = (ulonglong)uVar7;
  FUN_140001160("sum=%d\n",uVar6,param_3,param_4);
  if ((int)uVar7 < 0x186a1) {
    return 0;
  }
  FUN_140001090(uVar7 & 0xff,uVar6,param_3,param_4);
  pcVar1 = (code *)swi(3);
  uVar5 = (*pcVar1)();
  return uVar5;
}

