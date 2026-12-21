
undefined8 main(ulong param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  ulong uVar6;
  
  uVar6 = param_1;
  iVar1 = leaf_add(param_1,2);
  iVar2 = fact((int)uVar6 + 4,param_1 & 0xffffffff);
  iVar3 = apply(0x100000);
  iVar4 = classify(param_1 & 0xffffffff,"sum=%d\n");
  uVar5 = iVar1 + iVar2 + iVar3 + iVar4;
  __printf_chk(2);
  if (100000 < (int)uVar5) {
                    /* WARNING: Subroutine does not return */
    die(uVar5 & 0xff);
  }
  return 0;
}

