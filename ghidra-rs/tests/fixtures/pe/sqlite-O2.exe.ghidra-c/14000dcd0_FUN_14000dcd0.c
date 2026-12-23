
void FUN_14000dcd0(undefined8 *param_1,int param_2)

{
  longlong *plVar1;
  
  plVar1 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar1 + 9) & 0x24) == 0) {
    *plVar1 = (longlong)param_2;
    *(undefined2 *)(plVar1 + 1) = 4;
    return;
  }
  FUN_140034420(plVar1,(longlong)param_2);
  return;
}

