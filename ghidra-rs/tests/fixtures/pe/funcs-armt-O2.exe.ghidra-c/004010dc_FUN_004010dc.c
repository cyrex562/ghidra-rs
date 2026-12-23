
void FUN_004010dc(uint param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined4 extraout_r1;
  undefined4 extraout_r2;
  undefined4 extraout_r2_00;
  undefined4 extraout_r3;
  undefined4 extraout_r3_00;
  uint uVar5;
  code *UNRECOVERED_JUMPTABLE;
  
  iVar1 = FUN_00401000(param_1,2);
  iVar2 = FUN_00401010(param_1 + 4);
  iVar3 = FUN_00401090((undefined *)0x401135,param_1);
  iVar4 = FUN_004010a0(param_1);
  uVar5 = iVar1 + iVar2 + iVar3 + iVar4;
  FUN_00401b74("sum=%d\n",uVar5,extraout_r2,extraout_r3);
  if ((int)uVar5 < 0x186a1) {
                    /* WARNING: Could not recover jumptable at 0x0040112a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*UNRECOVERED_JUMPTABLE)(0);
    return;
  }
  FUN_004010be(uVar5 & 0xff,extraout_r1,extraout_r2_00,extraout_r3_00);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}

