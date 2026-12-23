
uint FUN_140017f10(longlong *param_1,byte *param_2,int param_3,uint param_4,undefined8 param_5,
                  longlong param_6,longlong param_7,longlong param_8)

{
  uint uVar1;
  
  uVar1 = FUN_1400183a0(param_1,param_2,param_3,param_4,param_5,param_6,param_7,param_8,0,0,
                        (int *)0x0);
  if ((uVar1 == 0) && (*(char *)((longlong)param_1 + 99) == '\0')) {
    return 0;
  }
  uVar1 = FUN_1400303b0(param_1,uVar1);
  return uVar1;
}

