
uint FUN_14000cdd0(longlong *param_1,longlong *param_2,longlong param_3,longlong *param_4)

{
  longlong *plVar1;
  uint uVar2;
  
  if (param_1 != (longlong *)0x0) {
    plVar1 = (longlong *)*param_1;
    if (0 < param_1[0x18]) {
      param_2 = param_1;
      FUN_14000cd20(plVar1,(longlong)param_1);
    }
    uVar2 = FUN_14000ce70(param_1,param_2,param_3,param_4);
    *(undefined4 *)((longlong)param_1 + 0x24) = 0x2df20da3;
    *(undefined4 *)(param_1 + 7) = 0;
    *(undefined2 *)((longlong)param_1 + 0xca) = 0xff02;
    param_1[8] = 0;
    param_1[6] = -0xffffffff;
    *(undefined4 *)(param_1 + 9) = 0;
    param_1[0xb] = 0;
    if ((uVar2 != 0) || (*(char *)((longlong)plVar1 + 99) != '\0')) {
      uVar2 = FUN_1400303b0(plVar1,uVar2);
      return uVar2;
    }
  }
  return 0;
}

