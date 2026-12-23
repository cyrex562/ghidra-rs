
undefined8 main(int param_1)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined8 uVar6;
  uint uVar7;
  
  __main();
  iVar2 = leaf_add(param_1,2);
  iVar3 = fact(param_1 + 4);
  iVar4 = apply(&triple,param_1);
  iVar5 = classify(param_1);
  uVar7 = iVar5 + iVar4 + iVar3 + iVar2;
  printf((char *)0x2731,(ulonglong)uVar7);
  if ((int)uVar7 < 0x186a1) {
    return 0;
  }
  die(uVar7 & 0xff);
  pcVar1 = (code *)swi(3);
  uVar6 = (*pcVar1)();
  return uVar6;
}

