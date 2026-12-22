
/* WARNING: Control flow encountered bad instruction data */

undefined8 main(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  
  iVar1 = func_0x01035910(param_1,2);
  iVar2 = func_0x01035928((long)((int)param_1 + 4));
  iVar3 = func_0x01035940(&PTR_triple_010359a0,param_1);
  iVar4 = func_0x01035958(param_1);
  uVar5 = iVar2 + iVar1 + iVar3 + iVar4;
  FUN_010122e4("sum=%d\n",(long)(int)uVar5);
  if (100000 < (int)uVar5) {
    func_0x01035970(uVar5 & 0xff);
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  return 0;
}

