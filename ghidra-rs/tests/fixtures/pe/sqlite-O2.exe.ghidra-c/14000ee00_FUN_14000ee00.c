
ulonglong FUN_14000ee00(undefined8 *param_1,uint param_2,undefined8 *param_3,undefined8 param_4,
                       undefined *param_5)

{
  longlong *plVar1;
  uint uVar2;
  ulonglong uVar3;
  undefined8 uVar4;
  undefined4 extraout_var;
  
  uVar3 = FUN_14000f0e0(param_1,param_2,(double)param_3,param_4);
  if ((int)uVar3 == 0) {
    if (param_3 == (undefined8 *)0x0) {
      uVar3 = 0;
    }
    else {
      uVar4 = FUN_14000d980((longlong *)((longlong)(int)param_2 * 0x38 + param_1[0x11] + -0x38),
                            param_3,(longlong)(int)param_4,'\0',param_5);
      uVar3 = 0;
      uVar2 = (uint)uVar4;
      if (uVar2 != 0) {
        plVar1 = (longlong *)*param_1;
        *(uint *)(plVar1 + 10) = uVar2;
        FUN_140020a40(plVar1,uVar2);
        uVar2 = FUN_1400303b0((longlong *)*param_1,uVar2);
        return CONCAT44(extraout_var,uVar2);
      }
    }
  }
  else if (param_5 + -1 < (undefined *)0xfffffffffffffffe) {
    uVar3 = uVar3 & 0xffffffff;
    (*(code *)param_5)(param_3);
  }
  return uVar3;
}

