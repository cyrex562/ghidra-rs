
undefined4 __cdecl FUN_004010e0(int param_1)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 uVar6;
  uint uVar7;
  
  iVar2 = FUN_00401010(&LAB_00401170,param_1);
  iVar3 = FUN_004010a0(param_1 + 4);
  iVar4 = FUN_004010d0(param_1,2);
  iVar5 = FUN_00401020(param_1);
  uVar7 = iVar2 + iVar3 + iVar4 + iVar5;
  FUN_00401140("sum=%d\n",(char)uVar7);
  if ((int)uVar7 < 0x186a1) {
    return 0;
  }
  FUN_00401080(uVar7 & 0xff);
  pcVar1 = (code *)swi(3);
  uVar6 = (*pcVar1)();
  return uVar6;
}

