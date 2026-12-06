
void FUN_1400035e0(uint param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 uVar1;
  
  uVar1 = __acrt_iob_func(2);
  FUN_14002a7a0(uVar1,"runtime error %d\n",(ulonglong)param_1,param_4);
                    /* WARNING: Subroutine does not return */
  _exit(0xff);
}

