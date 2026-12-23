
undefined8
FUN_1400010fc(uint param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
             undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  uint uVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  undefined8 extraout_x1;
  
  iVar3 = FUN_140001000(param_1,2);
  iVar4 = FUN_14000100c(param_1 + 4);
  iVar5 = FUN_1400010ac(&LAB_14000118c,param_1);
  iVar6 = FUN_1400010b8(param_1);
  uVar1 = iVar4 + iVar3 + iVar5 + iVar6;
  FUN_140001ebc("sum=%d\n",(ulonglong)uVar1,param_3,param_4,param_5,param_6,param_7,param_8);
  if (100000 < (int)uVar1) {
    FUN_1400010d0(uVar1 & 0xff,extraout_x1,param_3,param_4,param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
    pcVar2 = (code *)SoftwareBreakpoint(1,0x14000118c);
    (*pcVar2)();
  }
  return 0;
}

