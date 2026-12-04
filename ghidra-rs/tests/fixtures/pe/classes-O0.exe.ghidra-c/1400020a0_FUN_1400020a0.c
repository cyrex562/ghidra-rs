
int FUN_1400020a0(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 (*pauVar1) [16];
  
  if ((int)((longlong)param_1 % 5) == 4) {
    pauVar1 = FUN_140007930(0x10,(longlong)param_1 % 5 & 0xffffffff,param_3,param_4);
    FUN_140002e10((undefined4 *)pauVar1,param_1,"risky");
                    /* WARNING: Subroutine does not return */
    FUN_140007b90((longlong)pauVar1,&PTR_PTR_1400581c8,0,param_4);
  }
  return param_1 << 1;
}

