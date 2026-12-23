
uint FUN_1400303b0(longlong *param_1,uint param_2)

{
  longlong *plVar1;
  undefined2 uVar2;
  uint uVar3;
  
  if (param_2 == 0xc0a || *(char *)((longlong)param_1 + 99) != '\0') {
    if ((*(char *)((longlong)param_1 + 99) != '\0') && (*(int *)((longlong)param_1 + 0xe4) == 0)) {
      *(undefined1 *)((longlong)param_1 + 99) = 0;
      *(undefined4 *)(param_1 + 0x33) = 0;
      plVar1 = param_1 + 0x34;
      *(int *)plVar1 = (int)*plVar1 + -1;
      if ((int)*plVar1 == 0) {
        uVar2 = *(undefined2 *)((longlong)param_1 + 0x1a6);
      }
      else {
        uVar2 = 0;
      }
      *(undefined2 *)((longlong)param_1 + 0x1a4) = uVar2;
    }
    *(undefined4 *)(param_1 + 10) = 7;
    uVar3 = 7;
    FUN_140020a40(param_1,7);
  }
  else {
    uVar3 = param_2 & *(uint *)((longlong)param_1 + 0x54);
  }
  return uVar3;
}

