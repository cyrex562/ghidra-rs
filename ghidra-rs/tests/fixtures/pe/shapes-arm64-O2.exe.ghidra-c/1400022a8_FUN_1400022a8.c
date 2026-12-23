
void FUN_1400022a8(uint param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                  undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined8 uVar1;
  
  uVar1 = __acrt_iob_func(2);
  FUN_140024874(uVar1,"runtime error %d\n",(ulonglong)param_1,param_4,param_5,param_6,param_7,
                param_8);
                    /* WARNING: Subroutine does not return */
  _exit(0xff);
}

